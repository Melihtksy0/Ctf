"""
REFERENCE Modülü - Yaygın portlar, HTTP durum kodları, DNS kayıtları ve CTF metodoloji rehberi.
Tamamen çevrimdışı çalışır; yalnızca Python standart kütüphanesini kullanır.
"""

from __future__ import annotations

from Tools.common import (
    BOLD,
    CYAN,
    DIM,
    GREEN,
    PURPLE,
    RED,
    RESET,
    YELLOW,
    clear_output_area,
    print_module_header,
)

# (port, protokol/servis, kısa Türkçe açıklama, CTF kontrol ipucu)
COMMON_PORTS: list[tuple[int, str, str, str]] = [
    (21, "TCP / FTP", "Dosya transfer protokolü", "Anonymous giriş, versiyon zafiyeti, gizli dosya ve yükleme yetkisi kontrol et."),
    (22, "TCP / SSH", "Güvenli kabuk (uzaktan erişim)", "Banner/sürüm, zayıf parola, kullanıcı adı ve ele geçirilen SSH anahtarlarını dene."),
    (23, "TCP / Telnet", "Şifresiz uzaktan terminal erişimi", "Varsayılan kimlik bilgileri, banner bilgisi ve düz metin trafik sızıntısı kontrol et."),
    (25, "TCP / SMTP", "E-posta gönderim servisi", "VRFY/EXPN ile kullanıcı sayımı, open relay ve versiyon kontrolü yap."),
    (53, "TCP/UDP / DNS", "Alan adı çözümleme servisi", "Zone transfer (AXFR), ters DNS (PTR) ve alt alan adı keşfi dene."),
    (80, "TCP / HTTP", "Şifresiz web servisi", "Kaynak kod, robots.txt, dizin/vhost taraması, başlıklar ve form girdilerini incele."),
    (110, "TCP / POP3", "E-posta alma protokolü (şifresiz)", "Zayıf/varsayılan kimlik bilgileri ve mesaj içeriklerinde parola/ipucu ara."),
    (139, "TCP / NetBIOS-SSN", "NetBIOS oturum servisi (SMB)", "SMB paylaşımları, null session ve NetBIOS isim bilgilerini kontrol et."),
    (143, "TCP / IMAP", "E-posta erişim protokolü", "Kimlik doğrulama, klasör listeleme ve eski/hassas e-postaları kontrol et."),
    (443, "TCP / HTTPS", "TLS/SSL korumalı web servisi", "Sertifika SAN/CN alanları, vhost'lar, dizinler ve TLS zafiyetlerini incele."),
    (445, "TCP / SMB", "Windows/Samba dosya paylaşımı", "Anonim paylaşım, yazma izni, kullanıcı sayımı ve EternalBlue gibi bilinen açıkları kontrol et."),
    (1433, "TCP / MSSQL", "Microsoft SQL Server", "Varsayılan/zayıf sa parolası, xp_cmdshell ve bağlantı bilgileri ara."),
    (3306, "TCP / MySQL", "MySQL/MariaDB veritabanı", "Boş root parolası, kullanıcı tabloları, UDF/dosya okuma yetkilerini kontrol et."),
    (3389, "TCP / RDP", "Windows uzak masaüstü", "Geçerli kimlik bilgileri, NLA durumu ve BlueKeep gibi sürüm açıklarını kontrol et."),
    (5432, "TCP / PostgreSQL", "PostgreSQL veritabanı", "Varsayılan hesaplar, süper kullanıcı yetkileri ve komut çalıştırma olanaklarını incele."),
    (6379, "TCP / Redis", "Bellek içi anahtar-değer deposu", "Parolasız erişim, SSH anahtarı/webshell yazma ve hassas anahtarları kontrol et."),
    (8080, "TCP / HTTP-Alt", "Alternatif HTTP / proxy / panel", "Yönetim panelleri, Jenkins/Tomcat/proxy varsayılan hesapları ve dizinleri tara."),
    (8443, "TCP / HTTPS-Alt", "Alternatif HTTPS / yönetim arayüzü", "Sertifika bilgileri, admin arayüzleri, API uç noktaları ve sürüm bilgisini incele."),
]

# (kod, İngilizce ad, Türkçe açıklama)
HTTP_STATUS_CODES: list[tuple[int, str, str]] = [
    (100, "Continue", "İsteğin ilk kısmı alındı; istemci gövdeyi göndermeye devam edebilir."),
    (101, "Switching Protocols", "Sunucu protokol değiştirmeyi (ör. WebSocket) kabul etti."),
    (200, "OK", "İstek başarılı; içerik yanıtta döndürüldü."),
    (201, "Created", "İstek başarılı; yeni bir kaynak oluşturuldu."),
    (204, "No Content", "İstek başarılı ancak yanıt gövdesi boş."),
    (206, "Partial Content", "Range başlığına karşılık içeriğin yalnızca bir bölümü döndürüldü."),
    (301, "Moved Permanently", "Kaynak kalıcı olarak yeni URL'ye taşındı (Location başlığına bak)."),
    (302, "Found", "Geçici yönlendirme; CTF'te oturum/giriş yönlendirmelerini kontrol et."),
    (304, "Not Modified", "İçerik değişmedi; önbellekteki kopya kullanılabilir."),
    (307, "Temporary Redirect", "HTTP metodu korunarak geçici yönlendirme."),
    (308, "Permanent Redirect", "HTTP metodu korunarak kalıcı yönlendirme."),
    (400, "Bad Request", "Hatalı sözdizimi veya geçersiz istek parametreleri."),
    (401, "Unauthorized", "Kimlik doğrulama gerekli veya geçersiz (WWW-Authenticate başlığını incele)."),
    (403, "Forbidden", "Sunucu isteği anladı ancak erişimi reddetti; alternatif yol/metot dene."),
    (404, "Not Found", "İstenen kaynak bulunamadı."),
    (405, "Method Not Allowed", "Bu uç nokta için kullanılan HTTP metodu (GET/POST/PUT...) desteklenmiyor."),
    (408, "Request Timeout", "Sunucu isteğin tamamlanmasını beklerken zaman aşımına uğradı."),
    (413, "Payload Too Large", "İstek gövdesi sunucunun kabul ettiği boyut sınırını aştı."),
    (415, "Unsupported Media Type", "Content-Type başlığı veya veri formatı desteklenmiyor."),
    (418, "I'm a teapot", "Şaka amaçlı RFC 2324 kodu; CTF'te bazen gizli ipucu taşır."),
    (429, "Too Many Requests", "Hız sınırı (rate limit) aşıldı."),
    (500, "Internal Server Error", "Sunucu tarafında beklenmeyen hata; enjeksiyon veya debug ipucu olabilir."),
    (501, "Not Implemented", "İstek metodu veya özellik sunucu tarafından desteklenmiyor."),
    (502, "Bad Gateway", "Ara sunucu/gateway üst sunucudan geçersiz yanıt aldı."),
    (503, "Service Unavailable", "Servis geçici olarak kullanılamıyor veya aşırı yük altında."),
    (504, "Gateway Timeout", "Ara sunucu üst sunucudan zamanında yanıt alamadı."),
]

# (kayıt türü, Türkçe açıklama, CTF kullanım notu)
DNS_RECORDS: list[tuple[str, str, str]] = [
    ("A", "Alan adını IPv4 adresine eşler.", "Hedef IP ve alt alan adlarının hangi sunucuda barındığını doğrula."),
    ("AAAA", "Alan adını IPv6 adresine eşler.", "IPv4'te gizli kalan servisler bazen IPv6 adresinde açık olabilir."),
    ("CNAME", "Bir alan adını başka bir alan adına yönlendiren takma ad kaydı.", "İç servis adları veya subdomain takeover adaylarını tespit et."),
    ("MX", "Alan adının e-posta sunucularını ve önceliklerini belirtir.", "E-posta sunucusu keşfi ve hedef kullanıcı/alan adı bilgisinde kullanılır."),
    ("NS", "Alan adından yetkili DNS sunucularını listeler.", "Zone transfer (AXFR) denemelerini doğrudan yetkili NS sunucusuna yap."),
    ("TXT", "Alan adına bağlı serbest metin kayıtları (SPF, DKIM, doğrulama).", "CTF'te bayrak, gizli alt alan adı veya API doğrulama ipucu sıkça burada olur."),
    ("PTR", "IP adresini alan adına döndüren ters DNS kaydı.", "Gerçek sunucu/hostname ve vhost isimlerini ortaya çıkarabilir."),
    ("SOA", "Yetki bölgesi (zone) başlangıç bilgileri ve yönetici e-postası.", "Ana DNS sunucusu ve zone seri numarası bilgisini verir."),
    ("SRV", "Belirli servislerin sunucu adı ve port bilgisini tanımlar.", "Active Directory (Kerberos, LDAP) ve dahili servis keşfinde kritiktir."),
]

# (aşama başlığı, kısa özet, kontrol maddeleri)
CTF_METHODOLOGY: list[tuple[str, str, list[str]]] = [
    (
        "1. Keşif (Reconnaissance)",
        "Hedefin ağ yüzeyini ve temel bilgilerini topla.",
        [
            "VPN/ağ bağlantısını ve hedef erişilebilirliğini (ping/ICMP) doğrula.",
            "Hızlı port taraması yap, ardından bulunan tüm açık portları (TCP/UDP) detaylandır.",
            "WHOIS, DNS (A/AAAA/TXT/PTR/AXFR) ve varsa vhost/alt alan adı bilgilerini kaydet.",
        ],
    ),
    (
        "2. Enum (Sayım & Detaylandırma)",
        "Açık servislerden mümkün olan en fazla bilgiyi çıkar.",
        [
            "Her servisin sürümünü, banner bilgisini ve anonim/varsayılan erişimini kontrol et.",
            "Web servislerinde kaynak kod, robots.txt, çerezler, dizin ve parametreleri tara.",
            "SMB/FTP/SNMP/DNS/veritabanı gibi servislerde kullanıcı, paylaşım ve dosya listelerini topla.",
        ],
    ),
    (
        "3. Analiz / Zafiyet Tespiti",
        "Toplanan verilerden saldırı vektörünü belirle.",
        [
            "Servis sürümlerini bilinen zafiyetler (CVE) ve yapılandırma hatalarıyla eşleştir.",
            "Web girdilerinde SQLi, XSS, LFI/RFI, SSTI, komut enjeksiyonu ve IDOR olasılıklarını incele.",
            "Bulunan dosya, parola, hash veya token verilerini offline analiz/kırma için ayır.",
        ],
    ),
    (
        "4. Doğrulama & İlk Erişim",
        "En düşük riskli ve en güvenilir yöntemi önce test et.",
        [
            "Zafiyeti küçük ve kontrol edilebilir bir PoC ile doğrula (hedefi bozmaktan kaçın).",
            "Gerekirse shell/oturum hazırlığını ve dinleyici portunu kontrol et.",
            "Çalışan her adımı, kullanılan payload ve parametreleri not al.",
        ],
    ),
    (
        "5. Yetki Yükseltme & Flag",
        "Sistem içi keşifle hedef yetkiye ve kanıtlara ulaş.",
        [
            "Kullanıcı yetkileri, sudo hakları, SUID/SGID dosyaları, cron işleri ve servisleri kontrol et.",
            "Yapılandırma dosyaları, ortam değişkenleri ve geçmiş komutlarda parola/anahtar ara.",
            "User/root bayraklarını ve kanıt ekran/çıktılarını güvenli şekilde kaydet.",
        ],
    ),
    (
        "6. Not / Write-up",
        "Çözümü tekrar üretilebilir şekilde belgele.",
        [
            "Oturum notlarını ve komut geçmişini kronolojik olarak gözden geçir.",
            "Kritik bulgu -> istismar -> yetki yükseltme zincirini kısa ve net özetle.",
            "Write-up taslağını oluşturup hassas/gereksiz gürültüyü temizle.",
        ],
    ),
]

# Yaygın hash imzaları (uzunluk, önek, algoritma, John --format)
HASH_SIGNATURES: list[dict[str, str]] = [
    {
        "algorithm": "MD5",
        "length": "32",
        "prefix": "",
        "john_format": "Raw-MD5",
        "note": "128-bit hex özet (CTF'te en yaygın kısa hash)",
    },
    {
        "algorithm": "NTLM",
        "length": "32",
        "prefix": "",
        "john_format": "NT",
        "note": "Windows NTLM (MD4 UTF-16LE hex özet)",
    },
    {
        "algorithm": "LM",
        "length": "32",
        "prefix": "",
        "john_format": "LM",
        "note": "Eski Windows LAN Manager (boş yarı: aad3b435b51404ee)",
    },
    {
        "algorithm": "SHA-1",
        "length": "40",
        "prefix": "",
        "john_format": "Raw-SHA1",
        "note": "160-bit hex özet",
    },
    {
        "algorithm": "MySQL 4.1+",
        "length": "41",
        "prefix": "*",
        "john_format": "mysql-sha1",
        "note": "'*' ile başlayan 40 karakterlik çift SHA-1 hex özet",
    },
    {
        "algorithm": "SHA-224",
        "length": "56",
        "prefix": "",
        "john_format": "Raw-SHA224",
        "note": "224-bit hex özet",
    },
    {
        "algorithm": "SHA-256",
        "length": "64",
        "prefix": "",
        "john_format": "Raw-SHA256",
        "note": "256-bit hex özet",
    },
    {
        "algorithm": "SHA-384",
        "length": "96",
        "prefix": "",
        "john_format": "Raw-SHA384",
        "note": "384-bit hex özet",
    },
    {
        "algorithm": "SHA-512",
        "length": "128",
        "prefix": "",
        "john_format": "Raw-SHA512",
        "note": "512-bit hex özet",
    },
    {
        "algorithm": "bcrypt",
        "length": "60",
        "prefix": "$2a$ / $2b$ / $2y$",
        "john_format": "bcrypt",
        "note": "Blowfish tabanlı adaptif parola hash'i (maliyet faktörlü)",
    },
    {
        "algorithm": "MD5-crypt",
        "length": "~34",
        "prefix": "$1$",
        "john_format": "md5crypt",
        "note": "Linux/Unix modüler MD5 parola hash'i ($1$salt$hash)",
    },
    {
        "algorithm": "Apache APR1",
        "length": "~37",
        "prefix": "$apr1$",
        "john_format": "md5crypt",
        "note": "Apache htpasswd MD5 parola hash'i ($apr1$salt$hash)",
    },
    {
        "algorithm": "SHA-256-crypt",
        "length": "~55+",
        "prefix": "$5$",
        "john_format": "sha256crypt",
        "note": "Linux/Unix SHA-256 parola hash'i ($5$[rounds=N$]salt$hash)",
    },
    {
        "algorithm": "SHA-512-crypt",
        "length": "~98+",
        "prefix": "$6$",
        "john_format": "sha512crypt",
        "note": "Linux/Unix SHA-512 parola hash'i ($6$[rounds=N$]salt$hash)",
    },
    {
        "algorithm": "yescrypt",
        "length": "değişken",
        "prefix": "$y$",
        "john_format": "yescrypt",
        "note": "Modern Debian/Kali varsayılan Linux shadow hash formatı",
    },
    {
        "algorithm": "PBKDF2-SHA256",
        "length": "değişken",
        "prefix": "$pbkdf2-sha256$",
        "john_format": "PBKDF2-HMAC-SHA256",
        "note": "Yinelemeli HMAC-SHA256 anahtar türetme (passlib/Django)",
    },
    {
        "algorithm": "Argon2",
        "length": "değişken",
        "prefix": "$argon2",
        "john_format": "argon2",
        "note": "Modern bellek-zor (memory-hard) parola hash'i ($argon2id$ vb.)",
    },
]

# Yaygın CTF regex kalıpları ve güvenli Linux inceleme tek satırlıkları
REGEX_AND_NET_CARDS: dict[str, list[tuple[str, str, str]]] = {
    "regex": [
        (
            "IPv4 Adresi",
            r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b",
            "0–255 aralığında geçerli IPv4 adreslerini eşleştirir.",
        ),
        (
            "E-posta Adresi",
            r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
            "Log veya kaynak kod içindeki e-posta adreslerini yakalar.",
        ),
        (
            "JWT Token",
            r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*",
            "Üç parçalı Base64URL JWT belirteçlerini tespit eder.",
        ),
        (
            "URL (HTTP/HTTPS)",
            r"https?://[^\s\"'<>]+",
            "Metin veya HTML içindeki HTTP/HTTPS adreslerini çıkarır.",
        ),
        (
            "CTF Flag Kalıbı",
            r"\b(?:flag|ctf|htb|thm)\{[^}\r\n]+\}",
            "Yaygın CTF bayrak biçimlerini (flag{...}) grep -iE ile bulur.",
        ),
        (
            "SHA-256 Hex",
            r"\b[0-9a-fA-F]{64}\b",
            "64 karakterlik hex özet dizilerini tespit eder.",
        ),
    ],
    "net_sys": [
        (
            "Ağ Arayüzleri",
            "ip -br a",
            "Tüm arayüzleri ve IP adreslerini (tun0 dahil) özet tabloda gösterir.",
        ),
        (
            "Dinlenen Portlar",
            "ss -tulpn",
            "Açık TCP/UDP dinleme soketlerini ve süreç bilgilerini listeler.",
        ),
        (
            "HTTP Başlıkları",
            "curl -I http://hedef",
            "Yalnızca yanıt başlıklarını (Server, Location, Set-Cookie) inceler.",
        ),
        (
            "TLS Sertifikası",
            "openssl s_client -connect host:443",
            "HTTPS sertifika zinciri ve CN/SAN alanlarını görüntüler.",
        ),
        (
            "Geçici HTTP Sunucu",
            "python3 -m http.server 8000",
            "Bulunulan dizini TCP 8000 portundan güvenli biçimde paylaşır.",
        ),
        (
            "OpenSSH Sürümü",
            "ssh -V",
            "Yerel SSH istemci sürümünü doğrular.",
        ),
    ],
}

OPTIONS = [
    ("1", "Yaygın Portları Listele : CTF'te sık karşılaşılan 18 port ve kontrol ipucu"),
    ("2", "Port Ara                : Port numarası veya anahtar kelimeyle hızlı arama"),
    ("3", "HTTP Durum Kodları      : 1xx–5xx yaygın kodlar ve Türkçe açıklamalar"),
    ("4", "DNS Kayıt Türleri       : A, AAAA, CNAME, MX, NS, TXT, PTR, SOA, SRV"),
    ("5", "CTF Metodoloji Rehberi  : Keşif -> Enum -> Analiz -> Doğrulama -> Flag -> Write-up"),
    ("6", "Hash İmza & Uzunluk     : Yaygın hash tablosu ve örnek hash türü tahmini"),
    ("7", "Regex & Ağ/Sistem Kartı : CTF regex kalıpları ve güvenli Linux tek satırlıkları"),
]


def search_ports(query: str) -> list[tuple[int, str, str, str]]:
    """Port numarası veya anahtar kelimeyle COMMON_PORTS içinde arama yapar."""
    cleaned = query.strip().lower()
    if not cleaned:
        return list(COMMON_PORTS)

    matches: list[tuple[int, str, str, str]] = []
    for entry in COMMON_PORTS:
        port, service, desc, tip = entry
        searchable = f"{port} {service} {desc} {tip}".lower()
        if cleaned in searchable:
            matches.append(entry)
    return matches


def _is_hex_string(value: str) -> bool:
    """Verilen metnin boş olmayan salt onaltılık (hex) karakterlerden oluştuğunu doğrular."""
    return bool(value) and all(ch in "0123456789abcdefABCDEF" for ch in value)


def guess_hash_by_length(sample: str) -> list[dict[str, str]]:
    """
    Verilen örnek hash metninin uzunluğu, öneki ve hex yapısına göre olası
    hash algoritmalarını ve John `--format` değerlerini döndürür.
    """
    if not isinstance(sample, str):
        return []
    cleaned = sample.strip()
    if not cleaned:
        return []

    by_algo = {entry["algorithm"]: entry for entry in HASH_SIGNATURES}
    matches: list[dict[str, str]] = []

    if cleaned.startswith(("$2a$", "$2b$", "$2y$")):
        entry = dict(by_algo["bcrypt"])
        if len(cleaned) != 60:
            entry["note"] = f"{entry['note']} (uyarı: uzunluk {len(cleaned)}, standart 60)"
        matches.append(entry)
        return matches

    prefix_rules: list[tuple[str, str]] = [
        ("$pbkdf2-sha256$", "PBKDF2-SHA256"),
        ("$argon2", "Argon2"),
        ("$apr1$", "Apache APR1"),
        ("$1$", "MD5-crypt"),
        ("$5$", "SHA-256-crypt"),
        ("$6$", "SHA-512-crypt"),
        ("$y$", "yescrypt"),
    ]
    for prefix, algo_name in prefix_rules:
        if cleaned.startswith(prefix):
            matches.append(dict(by_algo[algo_name]))
            return matches

    if cleaned.startswith("*") and len(cleaned) == 41 and _is_hex_string(cleaned[1:]):
        matches.append(dict(by_algo["MySQL 4.1+"]))
        return matches

    if _is_hex_string(cleaned):
        length_str = str(len(cleaned))
        for entry in HASH_SIGNATURES:
            if not entry["prefix"] and entry["length"] == length_str:
                matches.append(dict(entry))

    return matches


def _pause() -> None:
    """Kullanıcıdan Enter bekler."""
    try:
        input(f"\n{DIM}[Devam etmek için Enter'a basın...]{RESET}")
    except (KeyboardInterrupt, EOFError):
        pass


def _print_ports(ports: list[tuple[int, str, str, str]], title: str) -> None:
    """Verilen port listesini okunabilir tablo halinde yazdırır."""
    print(f"\n{BOLD}{PURPLE}=== {title} ==={RESET}")
    if not ports:
        print(f"{YELLOW}[!] Eşleşen port veya servis bulunamadı.{RESET}")
        return
    print(f"{BOLD}{'PORT':<7} {'PROTOKOL / SERVİS':<20} AÇIKLAMA & CTF İPUCU{RESET}")
    print("-" * 78)
    for port, service, desc, tip in ports:
        print(f"{GREEN}{port:<7}{RESET} {CYAN}{service:<20}{RESET} {desc}")
        print(f"        {DIM}İpucu: {tip}{RESET}")
    print(f"\n{DIM}Toplam: {len(ports)} kayıt{RESET}")


def _print_http_codes() -> None:
    """HTTP durum kodlarını kategorilere ayrılmış biçimde yazdırır."""
    print(f"\n{BOLD}{PURPLE}=== HTTP Durum Kodları (1xx - 5xx) ==={RESET}")
    current_group = ""
    group_labels = {
        "1": "1xx - Bilgilendirme",
        "2": "2xx - Başarılı",
        "3": "3xx - Yönlendirme",
        "4": "4xx - İstemci Hatası",
        "5": "5xx - Sunucu Hatası",
    }
    for code, name, desc in HTTP_STATUS_CODES:
        group = str(code)[0]
        if group != current_group:
            current_group = group
            print(f"\n{BOLD}{CYAN}{group_labels.get(group, f'{group}xx')}{RESET}")
            print("-" * 70)
        color = GREEN if group == "2" else YELLOW if group in ("1", "3") else RED
        print(f"  {color}{code}{RESET} {BOLD}{name:<23}{RESET} {desc}")


def _print_dns_records() -> None:
    """DNS kayıt türlerini Türkçe açıklama ve CTF ipucu ile yazdırır."""
    print(f"\n{BOLD}{PURPLE}=== DNS Kayıt Türleri ==={RESET}")
    print(f"{BOLD}{'KAYIT':<8} AÇIKLAMA & CTF NOTU{RESET}")
    print("-" * 72)
    for rtype, desc, note in DNS_RECORDS:
        print(f"{GREEN}{rtype:<8}{RESET} {desc}")
        print(f"         {DIM}CTF Notu: {note}{RESET}")


def _print_methodology() -> None:
    """Adım adım CTF çözüm metodolojisi kontrol listesini yazdırır."""
    print(f"\n{BOLD}{PURPLE}=== CTF Çözüm Metodolojisi Kontrol Listesi ==={RESET}")
    for stage, summary, steps in CTF_METHODOLOGY:
        print(f"\n{BOLD}{CYAN}{stage}{RESET} — {DIM}{summary}{RESET}")
        for step in steps:
            print(f"  {GREEN}[ ]{RESET} {step}")


def _print_hash_signatures() -> None:
    """Hash imza/uzunluk tablosunu yazdırır ve isteğe bağlı örnek hash tahmini yapar."""
    print(f"\n{BOLD}{PURPLE}=== Hash İmza & Uzunluk Rehberi ==={RESET}")
    print(f"{BOLD}{'ALGORİTMA':<15} {'UZUNLUK':<9} {'ÖNEK':<19} {'JOHN --format'}{RESET}")
    print("-" * 78)
    for entry in HASH_SIGNATURES:
        prefix = entry["prefix"] or "(hex)"
        print(
            f"{GREEN}{entry['algorithm']:<15}{RESET} "
            f"{entry['length']:<9} "
            f"{CYAN}{prefix:<19}{RESET} "
            f"{YELLOW}{entry['john_format']}{RESET}"
        )
        print(f"                {DIM}{entry['note']}{RESET}")

    try:
        sample = input("\nAnaliz edilecek örnek hash (geçmek için boş bırakın): ").strip()
    except (KeyboardInterrupt, EOFError):
        return

    if not sample:
        return

    guesses = guess_hash_by_length(sample)
    print(f"\n{BOLD}{CYAN}--- Tahmin Sonuçları (uzunluk: {len(sample)}) ---{RESET}")
    if not guesses:
        print(f"{YELLOW}[!] Bu uzunluk/önek için eşleşen imza bulunamadı.{RESET}")
        return
    for item in guesses:
        print(
            f"  {GREEN}->{RESET} {BOLD}{item['algorithm']}{RESET} "
            f"(john --format={YELLOW}{item['john_format']}{RESET}) — {DIM}{item['note']}{RESET}"
        )


def _print_regex_and_net_cards() -> None:
    """CTF regex kalıplarını ve güvenli Linux inceleme tek satırlıklarını yazdırır."""
    print(f"\n{BOLD}{PURPLE}=== Regex & Ağ/Sistem Kontrol Kartları ==={RESET}")

    print(f"\n{BOLD}{CYAN}--- Yaygın CTF Regex Kalıpları ---{RESET}")
    for label, pattern, desc in REGEX_AND_NET_CARDS["regex"]:
        print(f"  {GREEN}{label}{RESET}: {YELLOW}{pattern}{RESET}")
        print(f"    {DIM}{desc}{RESET}")

    print(f"\n{BOLD}{CYAN}--- Güvenli Linux Ağ / Sistem İnceleme Komutları ---{RESET}")
    for label, command, desc in REGEX_AND_NET_CARDS["net_sys"]:
        print(f"  {GREEN}{label:<20}{RESET} {BOLD}{command}{RESET}")
        print(f"    {DIM}{desc}{RESET}")


def run() -> None:
    """Referans ve CTF metodoloji menüsünü çalıştırır."""
    while True:
        clear_output_area()
        print_module_header(
            category_title="REFERENCE (Port, HTTP, DNS & CTF Rehberi)",
            description="Çevrimdışı hızlı referans: yaygın portlar, HTTP durum kodları, DNS kayıtları ve CTF metodolojisi.",
            options=OPTIONS,
        )

        while True:
            try:
                choice = input("Seçim (ID): ").strip().lower()
            except (KeyboardInterrupt, EOFError):
                return

            if choice in ("0", "q"):
                return

            if choice == "1":
                _print_ports(COMMON_PORTS, "Yaygın Portlar ve CTF Kontrol İpuçları")
                _pause()
                break

            if choice == "2":
                try:
                    query = input("Port numarası veya anahtar kelime (tümü için boş bırakın): ").strip()
                except (KeyboardInterrupt, EOFError):
                    return
                results = search_ports(query)
                heading = f"Port Arama Sonuçları: '{query}'" if query else "Yaygın Portlar"
                _print_ports(results, heading)
                _pause()
                break

            if choice == "3":
                _print_http_codes()
                _pause()
                break

            if choice == "4":
                _print_dns_records()
                _pause()
                break

            if choice == "5":
                _print_methodology()
                _pause()
                break

            if choice == "6":
                _print_hash_signatures()
                _pause()
                break

            if choice == "7":
                _print_regex_and_net_cards()
                _pause()
                break

            print(f"{RED}[!] Geçersiz ID{RESET}")
