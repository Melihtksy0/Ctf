# CTF Yardımcı & Öğretim Aracı

Python ile yazılmış, CTF çözerken sık kullanılan araçları (`nmap`, `gobuster`, `hydra`, `medusa`, `sqlmap`, `commix`, `weevely`, `netcat`, `exiftool`, `steghide`, `hashid`, `msfvenom`, `metasploit`, `openvpn` vb.) parametre açıklamalarıyla hatırlatan ve `subprocess` üzerinden gerçekten çalıştıran menü tabanlı yardımcı programdır.

## Kurulum

- **Python 3.x** gereklidir.
- **Kali Linux veya Linux** ortamında çalıştırılması önerilir.
- Menüdeki araçların (`nmap`, `whois`, `dig`, `nc`, `ping`, `traceroute`, `gobuster`, `medusa`, `hydra`, `msfconsole`, `msfvenom`, `hash-identifier`, `hashid`, `john`, `exiftool`, `steghide`, `stegcracker`, `sqlmap`, `commix`, `weevely`, `openvpn`) sistemde kurulu ve `PATH` içinde olması gerekir.

## Çalıştırma

Proje ana dizininde (`CTF.py` ile aynı klasörde):

```bash
python3 CTF.py
```

*(Windows ortamında `python CTF.py` komutu da kullanılabilir. Linux dosya sistemleri büyük/küçük harf duyarlı olduğu için dosya adını `CTF.py` olarak yazın.)*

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
