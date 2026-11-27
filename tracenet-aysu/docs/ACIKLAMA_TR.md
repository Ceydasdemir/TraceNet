# Aysu Temizer – Modül Açıklaması (Türkçe)

Bu dosya, proposal'daki **"Raw Socket Probe Engine & Isolated Test Environment"**
modülünün ne yaptığını, nasıl çalıştığını ve sunumda nasıl anlatılacağını
özetler. İngilizce teknik detaylar `README.md` içindedir.

## 1. Benim sorumluluğum ne, ne değil?

Proposal'ın 6. bölümüne göre bana düşen işler:

1. **Raw socket ile ICMP Echo Request/Reply (kendi ping'imiz)**
2. **Raw UDP traceroute** (SOCK_RAW, CAP_NET_RAW)
3. **ICMP Type 3 Code 4 ile Path MTU Discovery**
4. **İzole Linux VM sandbox + netem/iptables fault injection + Wireshark .pcap doğrulama**

Bunlar **benim işim değil**, o yüzden koda girmedi:

* TNDP header'ı, TLV encode/decode ve state-machine teşhis motoru → **Eda**
* RFC 1035 DNS sorgusu ve DNS resolver benchmark → **Ceyda**

Modülüm ölçtüğü değerleri hazır bir arayüzle teslim eder:
`ProbeEngine().collect(hedef)` bir rapor döndürür. `report.tndp_metrics()` ise
`{0x10: RTT, 0x11: kayıp %, 0x12: PMTU}` değerlerini verir. Bu değerlerin
byte'a çevrilmesi Eda'nın modülünde yapılır.

## 2. Temel kavramlar

**Raw socket nedir?** Normal soketlerde (TCP/UDP) header'ları işletim sistemi
yazar. `SOCK_RAW` ile header'ları biz byte byte yazarız. Bu yüzden root ya da
`CAP_NET_RAW` yetkisi gerekir. Projede `os.system("ping ...")` gibi hazır
komutlar **hiç** kullanılmadı.

**ICMP Echo (ping):** Type 8 ile istek gönderilir, Type 0 ile cevap gelir.
Header 8 byte'tır: type, code, checksum, identifier, sequence. Checksum
RFC 1071'e göre hesaplanır: 16 bitlik kelimeler toplanır, taşmalar geri
eklenir ve sonucun tersi alınır.

**Traceroute:** Paketin TTL değeri 1, 2, 3… diye artırılarak gönderilir. TTL'i
0'a düşüren router **Time Exceeded (Type 11)** mesajı yollar; böylece her
adımdaki router'ın IP adresi öğrenilir. Hedefe ulaşıldığında, kullanılmayan
bir UDP portuna gittiği için hedef **Port Unreachable (Type 3 Code 3)**
cevabı döner.

**ICMP hata mesajının içinde ne var?** Router, hataya yol açan orijinal
paketin IP header'ını ve ilk 8 byte'ını mesajın içine koyar (RFC 792).
Gelen cevabın bizim hangi paketimize ait olduğunu bu sayede buluyoruz:
UDP'de port numarasına, ICMP'de id/seq değerine bakıyoruz.

**MTU ve PMTUD:** MTU, bir linkin taşıyabileceği en büyük paket boyutudur
(Ethernet'te 1500). Yol üzerindeki en küçük MTU'ya Path MTU denir. Paket
**DF (Don't Fragment)** bitiyle gönderildiğinde, linkten geçemeyecek kadar
büyükse router paketi bölmez, atar. Ardından **ICMP Type 3 Code 4
"Fragmentation Needed"** mesajı gönderir; bu mesajın 6–7. byte'larında
"Next-Hop MTU" yazar (RFC 1191).

**ICMP black hole:** Bazı firewall'lar bu ICMP mesajını engeller. O zaman
cevap hiç gelmez. Bu durumda kod ikili arama (binary search) yapar: önce
küçük bir paketin geçtiğini doğrular, sonra büyük ve küçük boyutların
ortasını dener.

## 3. Dosyalar ne işe yarıyor?

| Dosya | Görevi |
|---|---|
| `packets.py` | IPv4/ICMP/UDP header'larını `struct` ile oluşturma ve çözme, checksum, ICMP içindeki orijinal paketi okuma |
| `netutil.py` | Raw socket açma, yetki kontrolü, cevap bekleme döngüsü (`select`), arayüz MTU'su (`ioctl`), varsayılan route okuma (`/proc/net/route`) |
| `ping.py` | Kendi ping'imiz: RTT, kayıp %, jitter, TTL |
| `traceroute.py` | UDP traceroute (IP + UDP header'ı tamamen elle yazılır, `IPPROTO_RAW`) ve ICMP traceroute |
| `pmtud.py` | DF bitli problarla PMTU keşfi ve black-hole durumunda ikili arama |
| `engine.py` | Hepsini sırayla çalıştırıp tek bir rapor üretir (diğer modüllerin çağıracağı fonksiyon) |
| `lab/*.sh` | Test ağını kurar, hata enjekte eder, pcap kaydeder |
| `tools/pcap_check.py` | Kaydedilen pcap'lerdeki checksum, DF biti ve 3/4 mesajlarını otomatik kontrol eder |

## 4. Nasıl çalıştırılır?

```bash
# VM'i kurmak için (bilgisayarda VirtualBox ve Vagrant kurulu olmalı)
cd vm && vagrant up && vagrant ssh
cd ~/tracenet-probe

# Tek tek komutlar
sudo python3 -m tracenet.probe ping 8.8.8.8 -c 10
sudo python3 -m tracenet.probe trace 8.8.8.8
sudo python3 -m tracenet.probe pmtud 8.8.8.8
sudo python3 -m tracenet.probe report 8.8.8.8 --json

# İzole lab'da bütün testleri çalıştırmak için
sudo lab/setup_lab.sh
sudo lab/run_test_matrix.sh        # captures/*.pcap ve results/* dosyaları oluşur
sudo python3 -m unittest discover -s tests -v
sudo lab/teardown_lab.sh
```

**Lab topolojisi** (VM içinde, network namespace'lerle kurulur):

```
client 10.18.1.2 ── r1 ── r2 ══ server 10.18.3.2
                         (r2 → server linkinin MTU'su 1400)
```

Bu sayede traceroute'ta 3 hop, PMTUD'de ise r2'den gelen "MTU 1400" mesajı
garanti olarak görülür. Lab'daki client arayüzünün adı `eth0`'dır; bu yüzden
proposal'daki `tc ... dev eth0` komutları lab'da aynen çalışır.

## 5. Elde edilen sonuçlar (örnek çalıştırma)

* **Ping:** 20/20 cevap, %0 kayıp.
* **Traceroute (UDP ve ICMP):** 10.18.1.1 → 10.18.2.2 → 10.18.3.2.
* **PMTUD:** 1500 bayt gönderildi, r2'den "ICMP 3/4, MTU 1400" geldi, 1400
  bayt geçti; sonuç **PMTU = 1400**. MTU 1280 yapıldığında sonuç **1280**
  oldu.
* **Black hole (3/4 engellendi):** cevap gelmeyince ikili arama yapıldı ve 12
  probda yine **1400** bulundu.
* **%10 loss:** 200 paketten 182'si geldi, **%9 kayıp** ölçüldü.
* **DNS 53 engeli:** UDP/53 bloklandı ama **ICMP %0 kayıpla çalışmaya devam
  etti**. Bu sonuç, Eda'nın "DNS sorunu var, ağ sağlam" teşhisi için gereken
  veriyi sağlıyor.
* **Blackhole default route:** rapor `default_route_blackholed = true`
  gösterdi; hedefe gönderimde `EINVAL` hatası alındı ve kayıp %100 oldu.
* **pcap kontrolü:** checksum hatası yok, DF biti doğru, 3/4 mesajlarındaki
  MTU değerleri doğru.
* **Gecikme testi (netem delay):** bu ortamın çekirdeğinde netem modülü
  olmadığı için çalıştırılamadı. **Ubuntu VM'de bir kez çalıştırılmalı.**
  `provision.sh` modülü kuruyor. Gerçek internet hedeflerine (8.8.8.8 vb.)
  yapılacak testler de VM'de yapılmalı.

## 6. Sunumda sorulabilecek sorular

* **Neden `IP_PMTUDISC_PROBE` kullandın?** Çekirdek, daha önce gelen ICMP
  mesajlarından öğrendiği MTU'yu önbellekte tutar. PROBE modu bu önbelleği
  yok sayar, böylece her ölçüm gerçek yol üzerinde yapılır.
* **Gelen ICMP'nin bize ait olduğunu nasıl anlıyorsun?** Önce checksum
  kontrol edilir. Echo Reply'da identifier'a bakılır. Hata mesajlarında ise
  içerdeki orijinal paketin hedef IP'sine ve id/seq ya da UDP port değerine
  bakılır.
* **Neden her probu 2 kez deniyorsun?** Rastgele bir paket kaybı "MTU küçük"
  diye yanlış yorumlanmasın diye.
* **UDP traceroute'ta neden her probun portu farklı?** Gelen ICMP hata
  mesajının hangi proba ait olduğunu, içindeki porttan kesin olarak
  anlayabilmek için.
* **Next-Hop MTU 0 gelirse ne oluyor?** Eski router'lar bu alanı doldurmaz. O
  zaman RFC 1191'deki plateau tablosundaki bir sonraki küçük değer denenir
  (1492, 1006, ...).
* **Fault injection neden VM'de?** `tc` ve `iptables` komutları gerçek ağ
  arayüzünü bozabilir. VM ve namespace'ler sayesinde host bilgisayar hiç
  etkilenmez.
