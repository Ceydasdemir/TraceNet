import struct
import socket
import random
import time


def build_header(query_id):
    flags = 0x0100        # only RD=1 (Recursion Desired)
    question_count = 1
    answer_count = 0
    authority_count = 0
    additional_count = 0
    return struct.pack("!HHHHHH", query_id, flags, question_count,
                       answer_count, authority_count, additional_count)


def encode_domain_name(domain_name):
    result = b""
    for label in domain_name.split("."):
        length = len(label)
        result = result + bytes([length]) + label.encode()
    result = result + b"\x00"
    return result


def build_query(domain_name, query_id):
    header = build_header(query_id)
    question = encode_domain_name(domain_name) + struct.pack("!HH", 1, 1)
    return header + question


def parse_header(response):
    values = struct.unpack("!HHHHHH", response[:12])

    response_id = values[0]
    flags = values[1]
    question_count = values[2]
    answer_count = values[3]

    qr = (flags >> 15) & 1
    opcode = (flags >> 11) & 0xF
    aa = (flags >> 10) & 1
    tc = (flags >> 9) & 1
    rd = (flags >> 8) & 1
    ra = (flags >> 7) & 1
    rcode = flags & 0xF

    return {
        "id": response_id,
        "qr": qr,
        "opcode": opcode,
        "aa": aa,
        "tc": tc,
        "rd": rd,
        "ra": ra,
        "rcode": rcode,
        "question_count": question_count,
        "answer_count": answer_count,
    }


def skip_name(response, offset):
    while True:
        length = response[offset]
        if length == 0:
            return offset + 1
        if length >= 0xC0:
            return offset + 2
        offset = offset + length + 1


def parse_answers(response, answer_count):
    offset = 12
    offset = skip_name(response, offset)
    offset = offset + 4

    ip_list = []
    for i in range(answer_count):
        offset = skip_name(response, offset)
        record_type, record_class, ttl, data_length = struct.unpack(
            "!HHIH", response[offset:offset + 10])
        offset = offset + 10

        if record_type == 1:
            ip = str(response[offset]) + "." + str(response[offset + 1]) + "." \
                 + str(response[offset + 2]) + "." + str(response[offset + 3])
            ip_list.append(ip)

        offset = offset + data_length

    return ip_list


def query_resolver(domain_name, resolver_ip):
    query_id = random.randint(0, 65535)
    packet = build_query(domain_name, query_id)

    udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_socket.settimeout(2)

    start_time = time.perf_counter()
    try:
        udp_socket.sendto(packet, (resolver_ip, 53))
        response, address = udp_socket.recvfrom(512)
    except socket.timeout:
        udp_socket.close()
        return {"resolver": resolver_ip, "status": "TIMEOUT",
                "rtt_ms": None, "ip_list": []}
    except OSError:
        udp_socket.close()
        return {"resolver": resolver_ip, "status": "NETWORK_ERROR",
                "rtt_ms": None, "ip_list": []}
    end_time = time.perf_counter()
    udp_socket.close()

    rtt_ms = (end_time - start_time) * 1000

    if len(response) < 12:
        return {"resolver": resolver_ip, "status": "ERROR",
                "rtt_ms": rtt_ms, "ip_list": []}

    header = parse_header(response)

    if header["id"] != query_id:
        return {"resolver": resolver_ip, "status": "ID_MISMATCH",
                "rtt_ms": rtt_ms, "ip_list": []}

    if header["tc"] == 1:
        return {"resolver": resolver_ip, "status": "TRUNCATED",
                "rtt_ms": rtt_ms, "ip_list": []}

    if header["rcode"] == 0:
        status = "OK"
    elif header["rcode"] == 2:
        status = "SERVFAIL"
    elif header["rcode"] == 3:
        status = "NXDOMAIN"
    else:
        status = "ERROR"

    ip_list = parse_answers(response, header["answer_count"])

    return {"resolver": resolver_ip, "status": status,
            "rtt_ms": rtt_ms, "ip_list": ip_list}


def benchmark_resolver(domain_name, resolver_ip, repeat_count):
    rtt_list = []
    lost_count = 0
    last_status = "TIMEOUT"

    for i in range(repeat_count):
        result = query_resolver(domain_name, resolver_ip)
        last_status = result["status"]
        if last_status == "TIMEOUT" or last_status == "NETWORK_ERROR":
            lost_count = lost_count + 1
        else:
            rtt_list.append(result["rtt_ms"])
        time.sleep(0.2)

    loss_pct = lost_count / repeat_count * 100
    received = len(rtt_list)

    if received == 0:
        return {"resolver": resolver_ip, "status": last_status,
                "sent": repeat_count, "received": 0,
                "min_ms": None, "avg_ms": None, "max_ms": None,
                "jitter_ms": None, "loss_pct": loss_pct}

    min_ms = min(rtt_list)
    max_ms = max(rtt_list)
    avg_ms = sum(rtt_list) / received

    jitter_ms = 0
    if received > 1:
        total_diff = 0
        for i in range(1, received):
            total_diff = total_diff + abs(rtt_list[i] - rtt_list[i - 1])
        jitter_ms = total_diff / (received - 1)

    return {"resolver": resolver_ip, "status": last_status,
            "sent": repeat_count, "received": received,
            "min_ms": min_ms, "avg_ms": avg_ms, "max_ms": max_ms,
            "jitter_ms": jitter_ms, "loss_pct": loss_pct}


def build_dns_report(domain_name, resolver_list, repeat_count):
    report = []
    for resolver_ip in resolver_list:
        stats = benchmark_resolver(domain_name, resolver_ip, repeat_count)
        report.append(stats)
    return report


resolver_list = ["8.8.8.8", "1.1.1.1", "9.9.9.9"]
report = build_dns_report("google.com", resolver_list, 5)

for stats in report:
    print(stats["resolver"], "|", stats["status"], "|",
          "sent:", stats["sent"], "received:", stats["received"], "|",
          "avg:", stats["avg_ms"], "| loss:", stats["loss_pct"])