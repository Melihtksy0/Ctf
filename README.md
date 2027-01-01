# CTF Yardımcı & Öğretim Aracı

Python ile yazılmış, CTF çözerken sık kullanılan araçları (`nmap`, `gobuster`, `hydra`, `medusa`, `sqlmap`, `commix`, `weevely`, `netcat`, `exiftool`, `steghide`, `hashid`, `msfvenom`, `metasploit`, `openvpn` vb.) parametre açıklamalarıyla hatırlatan ve `subprocess` üzerinden gerçekten çalıştıran menü tabanlı yardımcı programdır.

## Kurulum

- **Python 3.8+** gereklidir (yalnızca standart kütüphane kullanılır, ek `pip install` gerekmez).
- **Kali Linux veya Linux** ortamında çalıştırılması önerilir.
- `nmap -sS / -O` ve `openvpn` gibi ayrıcalıklı işlemler için `sudo python3 CTF.py` kullanılması önerilir.
- Menüdeki araçların (`nmap`, `whois`, `dig`, `nc`, `ping`, `traceroute`, `gobuster`, `medusa`, `hydra`, `msfconsole`, `msfvenom`, `hash-identifier`, `hashid`, `john`, `exiftool`, `steghide`, `stegcracker`, `sqlmap`, `commix`, `weevely`, `openvpn`) sistemde kurulu ve `PATH` içinde olması gerekir.

## Çalıştırma

Proje ana dizininde (`CTF.py` ile aynı klasörde):

```bash
python3 CTF.py
```

*(Windows ortamında `python CTF.py` komutu da kullanılabilir. Linux dosya sistemleri büyük/küçük harf duyarlı olduğu için dosya adını `CTF.py` olarak yazın.)*

## Linux / Kali VM Hızlı Başlangıç

```bash
chmod +x CTF.py
./CTF.py --check          # Sistem/Python/yetki, eksik araç apt önerisi ve wordlist sağlık özeti
sudo ./CTF.py             # nmap -sS/-O, openvpn ve traceroute -I gibi ayrıcalıklı işlemler için
```

- Herhangi bir dizinden `python3 /tam/yol/CTF.py` şeklinde çalıştırılabilir.
- `rockyou.txt` eksikse Kali'de açıp kopyalamak için:

```bash
sudo gunzip -k /usr/share/wordlists/rockyou.txt.gz
cp /usr/share/wordlists/rockyou.txt Wordlist/rockyou.txt
```

## Kullanışlı Özellikler

- **Araç & Wordlist Sağlık Kontrolü (`99` / `--check`):** İşletim sistemi, Python sürümü ve `root`/`sudo` durumunu gösterir; 21 harici aracın `PATH` durumunu tablo halinde listeler, eksik araçlar için kopyalanabilir `sudo apt install ...` satırı önerir ve 14 beklenen wordlist dosyasının sağlık durumunu (`ok`, `gz_only`, `empty`, `missing`) yalnızca metadata kontrolüyle özetler.
- **Linux VPN IP Algılama:** Yerel IP tespitinde önce `tun0` ve `tap0` arayüzlerini (`fcntl.ioctl` ile) kontrol eder; bulunamazsa UDP socket fallback kullanır.
- **Önizleme / Dry-Run / Çıktı Kayıt Modu (`97`):** `Dry-Run` açıldığında komutlar çalıştırılmaz (`subprocess` çağrılmaz ve çıktı dosyası oluşturulmaz); `Önizleme` açıldığında her komut öncesi çalıştırma onayı sorulur; `Çıktıları Oturuma/Dosyaya Kaydet` (`--save-output`) açıldığında etkileşimli (TTY) olmayan araç çıktıları ekrana basılırken aynı zamanda aktif oturumun `outputs/` klasörüne veya proje kökündeki `outputs/` klasörüne (`YYYYMMDD_HHMMSS_<arac>.log`) kaydedilir (`.gitignore` ile hariç tutulur). Ayrıca `4` ile mevcut mod ve özel wordlist klasörü ayarları kalıcı olarak `~/.config/ctf-helper/config.json` dosyasına kaydedilebilir, `5` ile özel wordlist klasörü tanımlanabilir (boş Enter temizler). Açılışta `config.json` yüklenir; `--dry-run`, `--preview` ve `--save-output` CLI bayrakları kayıtlı ayarları geçersiz kılar.
- **Sudo Dosya Sahipliği Yönetimi (`SUDO_UID`/`SUDO_GID`):** Araç `sudo` altında çalıştırıldığında oluşturulan log, oturum ve çıktı dosya/dizinlerinin sahipliği Linux/POSIX ortamında `SUDO_UID`/`SUDO_GID` değerleri kullanılarak otomatik olarak çağıran kullanıcıya aktarılır.
- **OpenVPN Arka Plan Modu (`40`):** Ön planda bağlantıya (`Ctrl+C` ile kapanır) ek olarak `--daemon` (opsiyonel `--log`) ile arka planda VPN başlatma ve `tun0` durum kontrolü desteklenir; arka plan bağlantısı `sudo pkill openvpn` ile sonlandırılabilir.
- **Saf Python Modülleri (`7`, `8`, `23`, `24`):** Harici araç gerektirmeden çalışan alt ağ/CIDR hesaplayıcı (`7-SUBNET CALC`), pasif HTTP header / güvenlik başlıkları / `robots.txt` / `sitemap.xml` / TLS sertifika inceleyici (`8-WEB/TLS`), kodlama/çözme aracı (`23-CODEC`) ve temel dosya/adli bilişim analizi (`24-FORENSICS`).
- **Sistem Wordlist Fallback:** Bir wordlist özel klasörde ve `Wordlist/` dizininde yoksa otomatik olarak `/usr/share/wordlists` ve `/usr/share/seclists/...` (`Discovery/Web-Content`, `Discovery/DNS`, `Passwords`, `Usernames`) dizinleri yalnızca metadata kontrolüyle taranır; `--check` çıktısında `✓ <ad> (sistem: <yol>)` olarak gösterilir ve yalnızca `.gz` sürümü bulunursa `gunzip -k` ipucu verilir.
- **Referans & Oturum / Write-up (`50`, `51`):** Port, HTTP durum kodu, DNS kaydı ve CTF metodoloji rehberi (`50-REFERANS REHBER`) ile oturum bazlı not, geçmiş ve Markdown `writeup.md` taslağı oluşturma (`51-OTURUM & WRITE-UP`). Oturum dosyaları `sessions/` altında tutulur ve `.gitignore` ile hariç tutulur.
- **Oturum Hedef Hafızası:** Girilen son hedef (`IP`/alan adı/URL) oturum boyunca hatırlanır; sonraki hedef istemlerinde `[son_hedef]` varsayılanı gösterilir ve boş Enter ile tekrar kullanılabilir.
- **Komut Geçmişi Logu (`ctf_history.log`):** Çalıştırılan komutlar `[YYYY-AA-GG SS:DD:SS] [rc=<kod|?>] <komut>` formatında aktif oturumun `history.log` dosyasına veya `ctf_history.log` dosyasına eklenir (`.gitignore` ile hariç tutulur).

### Komut Satırı Argümanları

```bash
python3 CTF.py --check            # Araç kurulum durumunu yazdırıp çıkar
python3 CTF.py --history [N]      # Son N komut geçmişini yazdırıp çıkar (varsayılan: 20)
python3 CTF.py --dry-run          # Dry-run modunu etkinleştirir
python3 CTF.py --preview          # Çalıştırmadan önce onay (önizleme) modunu etkinleştirir
python3 CTF.py --save-output      # Etkileşimli olmayan araç çıktılarını outputs/ altına kaydeder
python3 CTF.py --session <ad>     # Belirtilen adla CTF oturumu başlatır
```

## Testler

```bash
python -m unittest discover -s tests -v
```

## Wordlist/ Klasörü

Temel wordlist dosyaları (Gobuster, Hydra ve Medusa için kullanılan 13 dosya) repoya dahil edilmiştir. Yalnızca büyük boyutu nedeniyle **`rockyou.txt`** hariç tutulmuştur:

- **`rockyou.txt`** — Kali Linux varsayılan yolu: `/usr/share/wordlists/rockyou.txt.gz`
  - Açmak için: `sudo gunzip /usr/share/wordlists/rockyou.txt.gz` ve ardından `Wordlist/rockyou.txt` olarak kopyalayın.

Repoda bulunan wordlist dosyaları:

- **Gobuster (`dir` / `dns` / `vhost`) için:**
  - `common.txt`
  - `DirBuster-2007_directory-list-2.3-small.txt`
  - `DirBuster-2007_directory-list-2.3-medium.txt`
  - `DirBuster-2007_directory-list-2.3-big.txt`
  - `raft-large-directories.txt`
  - `raft-large-files.txt`
  - `subdomains-top1million-5000.txt`
  - `subdomains-top1million-20000.txt`
- **Hydra / Medusa için:**
  - `top-usernames-shortlist.txt`
  - `fasttrack.txt`
  - `top-passwords-shortlist.txt`
  - `500-worst-passwords.txt`
  - `10k-most-common.txt`

> Not: Eksik veya `0 byte` olan wordlist seçildiğinde program çökmez, `[!] Wordlist bulunamadı/boş` uyarısı vererek işlemi iptal eder.

## Uyarı

> **Bu araç yalnızca izinli CTF/lab ortamlarında kullanılmalıdır.** Yetkisiz sistemlere karşı kullanımı yasa dışıdır.
