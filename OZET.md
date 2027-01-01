# Proje İyileştirme ve Doğrulama Özeti

## Yapılan Değişiklikler

### 1. Çekirdek Altyapı, Linux/Kali Uyumluluğu, CLI ve CI (`linux-core`)
- **`Tools/common.py`**:
  - **VPN Öncelikli Yerel IP Tespiti**: Opsiyonel `fcntl` importu ve `_get_interface_ip()` (`SIOCGIFADDR = 0x8915`) eklendi. `detect_local_ip()` POSIX/Linux ortamında önce `tun0` ve `tap0` arayüzlerini kontrol eder, yoksa UDP socket fallback'ine geçer.
  - **Wordlist Sağlık Kontrolü**: 14 dosyalık `EXPECTED_WORDLISTS` listesi ve yalnızca `os.path.exists` / `os.stat().st_size` kullanan (içerik okumayan) `check_wordlist_health()` eklendi (`ok`, `gz_only`, `empty`, `missing` durumları).
  - **Geliştirilmiş Araç & Sistem Durumu (`print_tool_status`)**: İşletim sistemi, Python sürümü, root/sudo yetki durumu, 21 araçlık `✓`/`✗` kurulum tablosu, eksik araçlar için Kali/Debian `sudo apt install -y ...` kurulum önerisi (`_APT_PACKAGES`) ve Wordlist sağlık özeti (`.gz` varsa `gunzip -k` ipucuyla) yazdırılır.
  - **Önceki Çekirdek Güvenceler Korundu**: Dry-Run / Önizleme modları, oturum bağlamı (`SESSIONS_DIR`, `get_history_log_path`, `read_history_lines`), hedef hafızası, parola maskeleme, `shell=False` zorlaması ve `timeout` desteği.
- **`CTF.py`**:
  - 1. satıra `#!/usr/bin/env python3` shebang'i ve `Tools` importları öncesine `sys.path` kök dizin eklemesi eklendi (farklı çalışma dizinlerinden sorunsuz çalıştırma); LF (`\n`) satır sonu korundu.
  - 22 modüllü `TOOL_MODULES`, `97` Dry-Run/Önizleme ve `99` Araç Kontrolü akışları ile CLI bayrakları (`--check`, `--history`, `--dry-run`, `--preview`, `--session`) korundu.
- **`Tools/ping_traceroute.py`**:
  - Seçenek `4` (`traceroute -I`) Linux'ta root olmadan çalıştırıldığında ham soket gereksinimi nedeniyle bloklamayan Türkçe `sudo` uyarısı eklendi.
- **`.gitattributes` ve `.github/workflows/ci.yml`**:
  - `.gitattributes` (LF): `* text=auto` ve `*.py`, `*.sh`, `*.md`, `*.yml` için `text eol=lf` tanımlandı.
  - `.github/workflows/ci.yml` (LF): `ubuntu-latest` / `windows-latest` × Python `3.10` / `3.12` matrisinde `py_compile` ve `python -m unittest discover -s tests -v` çalıştıran CI iş akışı eklendi.
- **`README.md`**: "Linux / Kali VM Hızlı Başlangıç" rehberi ve yeni özellik özetleri eklendi.

### 2. Kripto, Kodlama ve Forensics Genişletmeleri (`crypto-forensics`)
- **`Tools/codec.py` (ID `23`, mevcut `1–13` korundu, `14–16` eklendi)**:
  - `14`: Tekrarlayan anahtarlı `xor_bytes()` ve 0–255 arası İngilizce frekans puanlamalı `xor_single_byte_bruteforce()`.
  - `15`: İmza doğrulaması yapmadan çevrimdışı Base64URL header/payload çözen `decode_jwt()` (`header`, `payload`, `signature_present`, `alg`, `exp`, `iat`, `sub`; bozuk token'da `ValueError`).
  - `16`: `morse_encode()` / `morse_decode()` (A–Z, 0–9, noktalama) ve `html_encode()` / `html_decode()`.
- **`Tools/forensics.py` (ID `24`, mevcut `1–5` korundu, `6–8` eklendi)**:
  - `6`: 64KB chunk okuma ile 0.0–8.0 arası Shannon entropi hesaplayan ve Türkçe yorumlayan `compute_shannon_entropy()`.
  - `7`: ZIP ve TAR arşivlerini diske çıkarmadan inceleyen `inspect_archive()` (`MAX_ARCHIVE_ENTRIES=10_000`, ZipSlip/`..`/mutlak yol/symlink hedef kontrolü, şifreli ZIP bayrağı tespiti).
  - `8`: PNG imza, chunk listesi, 1MB/zlib sınırlı `tEXt`/`iTXt` metin çözümleme ve `IEND` sonrası ek veri (`trailing_bytes`) kontrolü yapan `inspect_png_chunks()`.

### 3. Oturum Yönetimi ve Referans Rehberi Genişletmeleri (`session-ref`)
- **`Tools/session_mgr.py` (ID `51`, mevcut `1–5` korundu, `6–8` eklendi)**:
  - `6`: `list_sessions()` (`name`, `path`, `note_lines`, `history_lines`, `has_writeup`) ve menüden tek tuşla aktif oturuma geçiş.
  - `7`: `notes.md` ve `history.log` içinde büyük/küçük harf duyarsız arama yapan `search_session()` (boş sorguda `ValueError`).
  - `8`: `export_session_report()` — `html.escape(..., quote=True)` + `Content-Security-Policy` korumalı koyu temalı `writeup.html` ve UTF-8 `report.json` dışa aktarımı (geçersiz formatta `ValueError`).
- **`Tools/reference.py` (ID `50`, mevcut `1–5` korundu, `6–7` eklendi)**:
  - `6`: 17 algoritmalık `HASH_SIGNATURES` tablosu ve uzunluk/önek/hex tabanlı `guess_hash_by_length()` (`john --format` önerisiyle).
  - `7`: `REGEX_AND_NET_CARDS` (`regex`: IPv4, e-posta, JWT, URL, CTF flag, SHA-256 hex; `net_sys`: `ip -br a`, `ss -tulpn`, `curl -I`, `openssl s_client`, `python3 -m http.server`, `ssh -V`).

### 4. Kararlılık, Çıktı Kaydı, Sahiplik Yönetimi ve Katalog Ayrıştırması (`stability-core`)
- **`Tools/_catalog.py` (yeni modül)**: `REQUIRED_TOOLS`, `APT_PACKAGES`, `EXPECTED_WORDLISTS`, `PASS_WORDLISTS` ve etkileşimli TTY araç listesi (`INTERACTIVE_TOOLS`) ayrı katalog modülüne taşındı; `Tools/common.py` üzerinden geriye dönük uyumlu re-export edildi.
- **`Tools/common.py`**:
  - **`fix_ownership(path)`**: Linux'ta `sudo` altında çalıştırıldığında oluşturulan oturum, geçmiş ve çıktı dosya/dizinlerinin sahipliğini `SUDO_UID`/`SUDO_GID` üzerinden çağıran kullanıcıya aktarır (root değilken veya Windows'ta atlar, `OSError`/`ValueError` dayanıklıdır).
  - **Canlı Çıktı Kaydı (`--save-output` / `set_save_output`)**: `OUTPUTS_DIR`, `is_save_output()`, `set_save_output()`, `get_outputs_dir()` eklendi. `run_command(..., interactive=False)` varsayılan `subprocess.run` akışını korur; kayıt modu açıkken (`stdout_path is None`) etkileşimsiz araçları `Popen` + `threading.Timer` ile ekrana ve `<session>/outputs/<YYYYMMDD_HHMMSS>_<arac>.log` (oturum yoksa `outputs/`) dosyasına canlı tee olarak yazar; `INTERACTIVE_TOOLS` (`msfconsole`, `openvpn`, `nc`, `hash-identifier`, `weevely`, `steghide`) veya `interactive=True` çağrılarında TTY'yi koruyup dosyaya yönlendirmez.
  - **`read_history_lines(limit)`**: `limit <= 0` için güvenli biçimde `[]` döndürür.
  - **`print_module_header(..., tool_bin=None)` & `print_tool_status()`**: Eksik harici araçlar için bloklamayan sarı uyarı ve `stegcracker` (`pipx install stegcracker`) / `nc` (`netcat-openbsd`) kurulum notları eklendi.
- **`CTF.py`**:
  - `print_main_menu()` satırları ANSI kodları temizlendiğinde en fazla `<= 78` karakter olacak şekilde düzenlendi; LF (`\n`) satır sonu ve 22 `TOOL_MODULES` korundu.
  - `--save-output` CLI bayrağı, menü `97` (`Önizleme / Dry-Run / Kayıt Modu`) altında seçenek `3` toggle'ı, durum satırında `KAYIT: AÇIK` göstergesi ve `--history N` (`N <= 0`) için Türkçe uyarı eklendi.
- **`.gitignore` ve `README.md`**: `outputs/` yok sayma kuralı eklendi; `--save-output`, `SUDO_UID`/`SUDO_GID` sahiplik aktarımı ve OpenVPN `--daemon` modu belgelendi.

### 5. VPN Arka Plan Modu, Oturum Çıktı Raporlaması ve Modül Başlık Uyarıları (`ux-vpn-session`)
- **`Tools/openvpn.py` (ID `40`)**:
  - Seçenek `1` (ön plan, `Ctrl+C` ile VPN kapanır uyarısı ve `post_note`) korundu.
  - Seçenek `2`: `--config <dosya.ovpn> --daemon` + opsiyonel `--log <dosya>` desteği (`timeout=15`, `tun0` ve `sudo pkill openvpn` notuyla) eklendi.
  - Seçenek `3`: VPN / `tun0` durum kontrolü (`detect_local_ip()` + Linux `ip -br a` / Windows `ipconfig`, `timeout=10`) eklendi.
- **`Tools/session_mgr.py` (ID `51`)**:
  - `session_dir`, `notes.md`, `writeup.md`, `writeup.html`, `report.json` oluşturma/yazma sonrası `common.fix_ownership(...)` çağrıları eklendi.
  - `list_session_outputs(session_dir)` eklendi; kaydedilen araç çıktıları `writeup.md` (`Kaydedilen Araç Çıktıları`), `writeup.html` (`html.escape` XSS korumalı) ve `report.json` (`"outputs"` anahtarı) içine dahil edildi.
- **`Tools/dig.py`, `Tools/whois.py`, `Tools/ping_traceroute.py`, `Tools/exiftool.py`, `Tools/openvpn.py`**: `print_module_header(..., tool_bin=...)` ile modül girişinde eksik araç uyarısı etkinleştirildi.

### 6. Pasif Web/TLS İnceleyici, Sistem Wordlist Fallback ve Kalıcı Ayarlar (`web-inspect-dev` & `config-fallback-dev`)
- **`Tools/web_inspect.py` (yeni modül, ID `8` / `8-WEB/TLS`, yalnızca stdlib)**:
  - `normalize_http_url()`: Şema yoksa `http://` (`:443` bitişinde `https://`) ekler, IPv6 (`[::1]:443`) destekler, `http`/`https` dışındaki şemaları (`ftp`, `file`, `javascript`, `data`) ve kontrol karakterlerini `ValueError` ile reddeder.
  - `inspect_http_headers()`: `CTF-Helper/1.0` `User-Agent` ile pasif HTTP isteği yapar; 200 ve `HTTPError` (403/404 vb.) yanıt başlıklarını okur, 6 güvenlik başlığını (`Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`) mevcut/eksik ayırır ve `Set-Cookie` bayraklarını (`HttpOnly`, `Secure`, `SameSite`) çözümler.
  - `fetch_robots_sitemap()`: Origin üzerinden `/robots.txt` ve `/sitemap.xml` dosyalarını `max_bytes` (varsayılan 64KB) sınırıyla okur; 404/`HTTPError`/`URLError` hatalarını fırlatmadan raporlar.
  - `inspect_tls_cert()`: URL veya çıplak IPv4/IPv6 host bilgisini ayırıp `ssl.create_default_context()` + `server_hostname` ile sertifika `subject`, `issuer`, `SAN`, geçerlilik tarihleri, TLS sürümü ve şifreleme bilgisini döndürür.
- **`Tools/_catalog.py` ve `Tools/common.py`**:
  - **Sistem Wordlist Fallback**: `SYSTEM_WORDLIST_DIRS` (`/usr/share/wordlists` ve 4 `seclists` alt dizini) eklendi ve `Tools/common.py` üzerinden re-export edildi. `wordlist_ref()` yalnızca metadata (`exists`/`stat`) kullanarak sırasıyla özel klasör -> `Wordlist/` -> `SYSTEM_WORDLIST_DIRS` (`[Not] Sistem wordlist kullanılıyor: ...`, yalnızca `.gz` varsa `gunzip -k` ipucu) -> `resolve_wordlist_path()` sırasını izler.
  - **`check_wordlist_health(..., system_dirs=None)` & `print_tool_status()`**: Sistem dizininde bulunan dosyalar `system_fallback` + `"path"` ile raporlanır, hazır sayısına dahil edilir ve `✓ <ad> (sistem: <yol>)` biçiminde gösterilir.
  - **Kalıcı Kullanıcı Yapılandırması (`config.json`)**: `CONFIG_PATH` (`~/.config/ctf-helper/config.json`), `get_custom_wordlist_dir()`, `set_custom_wordlist_dir()`, `load_user_config()` (eksik/bozuk/dict-dışı JSON'da güvenli `{}`), `save_user_config()` (`fix_ownership()` çağırır) ve tip kontrollü `apply_user_config()` eklendi.
- **`CTF.py` ve `README.md`**:
  - `web_inspect` import edilip `TOOL_MODULES["8"]` eklendi (toplam **23 modül**); ana menüde `8-WEB/TLS` gösterilir ve tüm satırlar ANSI temizlenmiş `<= 78` karakter sınırındadır (LF `\n` korundu).
  - `main()` açılışta `apply_user_config(load_user_config())` uygular; ardından `--dry-run`, `--preview`, `--save-output` CLI bayrakları kayıtlı ayarları geçersiz kılar.
  - Menü `97` içine `4` (`config.json` kalıcı kayıt) ve `5` (özel wordlist klasörü ayarla / boş Enter ile temizle) eklendi; yeni özellikler `README.md` dosyasına işlendi.

### 7. Test Paketi (`tests/test_ctf.py`)
- Tamamen standart kütüphane (`unittest`, `unittest.mock`, `tempfile`, `ast`, `email.message`, `urllib.error`, `ssl`, `socket`) ile önceki 65 test korundu; 23 modül kontrolü, `web_inspect` (URL normalleştirme, 200 & 403 `HTTPError` başlık/çerez/6 güvenlik başlığı, `robots.txt`/`sitemap.xml` truncation/404/`URLError`, mocked TLS sertifika, `run()` çıkış), `wordlist_ref` ve `check_wordlist_health` (özel klasör -> yerel -> `system_fallback` ve `.gz` ipucu), `config.json` round-trip + bozuk JSON dayanıklılığı, menü `97` (`4`/`5`) ve CLI bayraklarının kayıtlı ayarları ezmesi testleri eklendi.

---

## Doğrulama / Test Sonuçları

- **`python -m py_compile` (Başarılı, exit code 0)**: `CTF.py`, tüm `Tools/*.py` (26 dosya, `Tools/_catalog.py` ve `Tools/web_inspect.py` dahil) ve `tests/test_ctf.py` (toplam **28 dosya**) hatasız derlendi; tüm `.py` dosyalarında CRLF (`\r\n`) = `0`.
- **`python -m unittest discover -s tests -v` (Başarılı — 75 / 75 test geçti, 1.222 sn)**:
  - `TestCTFMain` (11 test): Banner, **23 modül** + `callable(mod.run)`, `CTF.py` shebang & LF, `print_main_menu()` (`8-WEB/TLS` dahil) genişlik `<= 78`, `parse_args`, `--check`, `--history` (`0` ve negatif uyarıları dahil), `--dry-run`/`--preview`/`--save-output`/`--session`, menü `97` (`1`/`2`/`3` toggle + `4` `config.json` kayıt + `5` özel wordlist klasörü ayarlama/temizleme), CLI bayraklarının kayıtlı `config.json` ayarlarını ezmesi ve menü `99`.
  - `TestCommonHelpers` (26 test): `wordlist_ref` (özel klasör -> `Wordlist/` -> `system_dirs` `system_fallback` -> `.gz` `gunzip -k` ipucu), `check_wordlist_health` (`system_fallback` + `print_tool_status` çıktısı), `save_user_config` / `load_user_config` / `apply_user_config` (round-trip + bozuk/dict-dışı JSON ve yanlış tip dayanıklılığı), `fix_ownership`, canlı tee çıktı kaydı + TTY koruma, `print_module_header(tool_bin=...)`, `detect_local_ip`, dry-run, önizleme, oturum geçmişi, parola maskeleme, `shell=False` zorlaması ve wordlist/port/hedef/timeout testleri.
  - `TestWebInspectModule` (5 test): `normalize_http_url` (şema/`:443`/IPv6/geçersiz şemalar), `inspect_http_headers` (mocked 200 ve `HTTPError` 403 + `Set-Cookie` bayrakları + 6 güvenlik başlığı), `fetch_robots_sitemap` (200 truncated, 404 `HTTPError`, `URLError`), `inspect_tls_cert` (mocked `ssl` + `socket` + geçersiz port/host) ve `run()` `'q'` çıkışı.
  - `TestCodecModule` (7 test): Base64/Base32/Hex/URL/ROT13/Caesar/Binary + `xor_bytes`, `xor_single_byte_bruteforce`, `decode_jwt`, `morse_encode`/`morse_decode`, `html_encode`/`html_decode`.
  - `TestForensicsModule` (6 test): Chunk hash, magic bytes, `extract_strings`/`find_flag_patterns` + `compute_shannon_entropy`, `inspect_archive`, `inspect_png_chunks`.
  - `TestSubnetCalcModule` (3 test): IPv4 (`/24`, `/31`, `/32`), IPv6 (`/64`, `/128`), `is_ip_in_subnet` ve geçersiz CIDR.
  - `TestReferenceModule` (3 test): `search_ports`, HTTP/DNS/metodoloji tabloları + `HASH_SIGNATURES`, `guess_hash_by_length`, `REGEX_AND_NET_CARDS`.
  - `TestSessionManagerModule` (4 test): `sanitize_session_name`, oturum yaşam döngüsü, `list_sessions`, `search_session`, `export_session_report` (`html` XSS escape + CSP, `json`), `list_session_outputs` + `fix_ownership`.
  - `TestNetworkModules` (7 test): `dig`, `whois`, `ping_traceroute`, `openvpn` (`--daemon` + `tun0` durum kontrolü), 5 modülde `print_module_header(..., tool_bin=...)`.
  - `TestStaticChecks` (3 test): **0 kullanılmayan import**, **0 gerçek `shell=True` çağrısı**, `.gitattributes` ve `.github/workflows/ci.yml` varlık & LF satır sonu kontrolü.
- **Farklı Çalışma Dizininden `CTF.py --check` Doğrulaması (Başarılı, exit code 0)**:
  - `%TEMP%` (`C:\Users\Melih\AppData\Local\Temp`) dizininden `python c:\Users\Melih\Desktop\Ctf-1\CTF.py --check` çalıştırıldı; exit `0`, `2 / 21` araç, `13 / 14` wordlist (`rockyou.txt` eksik uyarısı) ve Kali `sudo apt install -y ...` önerisi sorunsuz görüntülendi.

---

## Sanal Linux / Kali VM Test Kontrol Listesi

Projeyi Kali Linux veya Ubuntu VM üzerine kopyaladıktan/klonladıktan sonra aşağıdaki adımları sırayla doğrulayın:

1. **Çalıştırma İzni ve Satır Sonu Kontrolü**
   ```bash
   cd /yol/Ctf-1
   file CTF.py                     # "CRLF" yazmamalı (ASCII/UTF-8 text)
   chmod +x CTF.py
   ```
2. **Farklı Dizinden Sistem, Araç ve Wordlist Kontrolü**
   ```bash
   (cd /tmp && /yol/Ctf-1/CTF.py --check)
   ./CTF.py --check
   ```
   - OS/Python/Yetki satırının, kurulu araçların (`✓`/`✗`) ve eksik paketler için `sudo apt install -y ...` komutunun doğru göründüğünü kontrol edin.
   - Eksik araç varsa önerilen `sudo apt update && sudo apt install -y ...` komutunu çalıştırın.
3. **Birim Testlerini ve Derleme Kontrolünü Çalıştırma**
   ```bash
   python3 -m unittest discover -s tests -v
   ```
   - Tüm testlerin (**75 / 75**) Linux üzerinde de `OK` döndüğünü doğrulayın.
   - `./CTF.py --history 0` komutunun Türkçe uyarı verip çıktığını kontrol edin.
4. **Sistem Wordlist Fallback ve `rockyou.txt` Hazırlığı**
   - Kali üzerinde `/usr/share/wordlists/rockyou.txt` açıldığında (`sudo gunzip -k /usr/share/wordlists/rockyou.txt.gz`), `Wordlist/` içine kopyalamadan bile `./CTF.py --check` çıktısında `✓ rockyou.txt (sistem: /usr/share/wordlists/rockyou.txt)` ve `Wordlist: 14 / 14 hazır.` göründüğünü doğrulayın.
   - Yalnızca `.gz` mevcutsa araç içi seçimde `gunzip -k` ipucunun verildiğini, isterseniz proje `Wordlist/` içine de kopyalayabileceğinizi test edin:
     ```bash
     sudo gunzip -k /usr/share/wordlists/rockyou.txt.gz
     # İsteğe bağlı yerel kopya:
     # cp /usr/share/wordlists/rockyou.txt Wordlist/rockyou.txt
     ```
5. **Kalıcı Ayarlar (`config.json`), Özel Wordlist Klasörü ve `8-WEB/TLS` Duman Testi**
   - Menü `97` -> `5` ile özel bir wordlist klasörü tanımlayıp `4` ile `~/.config/ctf-helper/config.json` dosyasına kaydedin; uygulamayı yeniden başlatınca ayarların otomatik yüklendiğini ve `--dry-run` / `--preview` / `--save-output` CLI bayraklarının kayıtlı ayarları ezdiğini doğrulayın.
   - Menü `8` (`8-WEB/TLS`) üzerinden bir test hedefine karşı `1` (HTTP Header & 6 güvenlik başlığı + `Set-Cookie`), `2` (`robots.txt` & `sitemap.xml`) ve `3` (TLS sertifika) ekranlarını doğrulayın.
6. **Yetki (`sudo`), Sahiplik Aktarımı ve VPN (`--daemon` / `tun0`) Testleri**
   - Standart kullanıcıyla `./CTF.py --dry-run` açıp modül `5` (Ping/Traceroute) -> seçenek `4` (`traceroute -I`) seçiminde Türkçe `sudo` uyarısının göründüğünü doğrulayın.
   - `sudo ./CTF.py --session kali-sudo --save-output` ile bir komut (örn. `ping` veya `dig`) çalıştırıp `ls -la sessions/kali-sudo/` çıktısında `notes.md`, `history.log` ve `outputs/*.log` dosyalarının `root` yerine normal kullanıcıya ait olduğunu (`fix_ownership`) doğrulayın.
   - OpenVPN (`40`) -> seçenek `2` (`--daemon`, opsiyonel `--log`) ile arka planda VPN başlatıp seçenek `3` ile `tun0` IP adresinin ve `ip -br a` çıktısının görüntülendiğini, ardından `sudo pkill openvpn` ile bağlantının kapatıldığını doğrulayın.
   - TryHackMe/HTB VPN bağlıyken (`tun0` aktifken) `msfvenom` / `netcat` yerel IP önerisinin `tun0` adresini yakaladığını kontrol edin.
7. **Canlı Çıktı Kaydı (`--save-output`), TTY Koruma ve Oturum Raporlama Duman Testi**
   - `./CTF.py --session kali-smoke --save-output` (veya menü `97` -> `3`) ile etkileşimsiz bir araç çalıştırıp çıktının hem ekranda hem `sessions/kali-smoke/outputs/*.log` dosyasında oluştuğunu doğrulayın; `msfconsole` / `nc` gibi etkileşimli araçlarda TTY'nin korunduğunu gözlemleyin.
   - Modül `51` (Oturum & Write-up) üzerinden `writeup.md`, `writeup.html` ve `report.json` üretip `Kaydedilen Araç Çıktıları` / `"outputs"` bölümlerinin dolduğunu doğrulayın.
   - Modül `23` (XOR/JWT/Morse), `24` (Entropi/Arşiv/PNG) ve `50` (Hash imza/Regex) ekranlarını deneyin.
8. **`git status` ve Temizlik Kontrolü**
   ```bash
   git status
   ```
   - `Wordlist/rockyou.txt`, `sessions/`, `outputs/`, `ctf_history.log` ve `__pycache__/` dosyalarının `.gitignore` sayesinde takip edilmediğini (`untracked` olarak sızmadığını) doğrulayın.
