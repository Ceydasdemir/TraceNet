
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
    domain_name = domain_name.strip().rstrip(".")
    if not domain_name:
        return b"\x00"
    result = b""
    for label in domain_name.split("."):
        encoded = label.encode("ascii")
        length = len(encoded)
        if length == 0 or length > 63:
            raise ValueError(f"Invalid DNS label length for '{label}'")
        result = result + bytes([length]) + encoded
    result = result + b"\x00"
    return result


def build_query(domain_name, query_id):
    header = build_header(query_id)
    question = encode_domain_name(domain_name) + struct.pack("!HH", 1, 1)
    return header + question


def parse_header(response):
    if len(response) < 12:
        raise ValueError("DNS response too short (must be at least 12 bytes)")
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
    resp_len = len(response)
    while True:
        if offset >= resp_len:
            raise ValueError("Truncated DNS name in response")
        length = response[offset]
        if length == 0:
            return offset + 1
        if length >= 0xC0:
            if offset + 1 >= resp_len:
                raise ValueError("Truncated DNS compression pointer")
            return offset + 2
        if length > 63:
            raise ValueError(f"Invalid DNS label length byte: {length}")
        offset = offset + length + 1
        if offset > resp_len:
            raise ValueError("Truncated DNS label in response")


def parse_answers(response, answer_count, question_count=1):
    offset = 12
    for _ in range(question_count):
        offset = skip_name(response, offset)
        if offset + 4 > len(response):
            raise ValueError("Truncated DNS question section")
        offset = offset + 4

    ip_list = []
    for _ in range(answer_count):
        offset = skip_name(response, offset)
        if offset + 10 > len(response):
            raise ValueError("Truncated DNS resource record header")
        record_type, record_class, ttl, data_length = struct.unpack(
            "!HHIH", response[offset:offset + 10])
        offset = offset + 10

        if offset + data_length > len(response):
            raise ValueError("Truncated DNS resource record data")

        if record_type == 1 and data_length == 4:
            ip = (
                f"{response[offset]}.{response[offset + 1]}."
                f"{response[offset + 2]}.{response[offset + 3]}"
            )
            ip_list.append(ip)

        offset = offset + data_length

    return ip_list


def _error_result(resolver_ip, status, rtt_ms=None):
    return {
        "resolver": resolver_ip,
        "status": status,
        "rtt_ms": rtt_ms,
        "ip_list": [],
    }


def query_resolver(domain_name, resolver_ip, timeout=2.0):
    query_id = random.randint(0, 65535)
    packet = build_query(domain_name, query_id)

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_socket:
        udp_socket.settimeout(timeout)

        start_time = time.perf_counter()
        try:
            udp_socket.sendto(packet, (resolver_ip, 53))
            response, _address = udp_socket.recvfrom(4096)
        except socket.timeout:
            return _error_result(resolver_ip, "TIMEOUT")
        except OSError:
            return _error_result(resolver_ip, "NETWORK_ERROR")
        end_time = time.perf_counter()

    rtt_ms = (end_time - start_time) * 1000

    if len(response) < 12:
        return _error_result(resolver_ip, "ERROR", rtt_ms)

    header = parse_header(response)

    if header["id"] != query_id:
        return _error_result(resolver_ip, "ID_MISMATCH", rtt_ms)

    if header["qr"] != 1:
        return _error_result(resolver_ip, "ERROR", rtt_ms)

    if header["tc"] == 1:
        return _error_result(resolver_ip, "TRUNCATED", rtt_ms)

    if header["rcode"] == 0:
        status = "OK"
    elif header["rcode"] == 2:
        status = "SERVFAIL"
    elif header["rcode"] == 3:
        status = "NXDOMAIN"
    else:
        status = "ERROR"

    try:
        ip_list = parse_answers(
            response,
            header["answer_count"],
            question_count=header["question_count"],
        )
    except ValueError:
        return _error_result(resolver_ip, "ERROR", rtt_ms)

    return {"resolver": resolver_ip, "status": status,
            "rtt_ms": rtt_ms, "ip_list": ip_list}


def benchmark_resolver(domain_name, resolver_ip, repeat_count, sleep_interval=0.2):
    if repeat_count <= 0:
        raise ValueError("repeat_count must be greater than 0")

    rtt_list = []
    lost_count = 0
    ok_count = 0
    failure_statuses = []

    for i in range(repeat_count):
        result = query_resolver(domain_name, resolver_ip)
        status = result["status"]

        if status == "OK":
            ok_count += 1
            rtt_list.append(result["rtt_ms"])
        elif status in ("TIMEOUT", "NETWORK_ERROR"):
            lost_count += 1
            failure_statuses.append(status)
        else:
            failure_statuses.append(status)
            if result["rtt_ms"] is not None:
                rtt_list.append(result["rtt_ms"])

        if i < repeat_count - 1 and sleep_interval > 0:
            time.sleep(sleep_interval)

    overall_status = (
        "OK"
        if ok_count > 0
        else max(set(failure_statuses), key=failure_statuses.count)
    )

    loss_pct = lost_count / repeat_count * 100
    received = len(rtt_list)

    if received == 0:
        return {"resolver": resolver_ip, "status": overall_status,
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

    return {"resolver": resolver_ip, "status": overall_status,
            "sent": repeat_count, "received": received,
            "min_ms": min_ms, "avg_ms": avg_ms, "max_ms": max_ms,
            "jitter_ms": jitter_ms, "loss_pct": loss_pct}


def build_dns_report(domain_name, resolver_list, repeat_count):
    report = []
    for resolver_ip in resolver_list:
        stats = benchmark_resolver(domain_name, resolver_ip, repeat_count)
        report.append(stats)
    return report


if __name__ == "__main__":
    resolver_list = ["8.8.8.8", "1.1.1.1", "9.9.9.9"]
    report = build_dns_report("google.com", resolver_list, 5)

    for stats in report:
        print(
            stats["resolver"], "|",
            stats["status"], "|",
            "sent:", stats["sent"],
            "received:", stats["received"], "|",
            "avg:", stats["avg_ms"], "|",
            "loss:", stats["loss_pct"]
        )
