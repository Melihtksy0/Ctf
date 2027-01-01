"""
Pasif HTTP Header, Güvenlik Başlıkları, robots.txt/sitemap.xml ve TLS Sertifika İnceleyici.
Yalnızca Python standart kütüphanesi kullanır (harici paket gerektirmez).
"""

from __future__ import annotations

import ipaddress
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request

from Tools.common import (
    BOLD,
    CYAN,
    DIM,
    GREEN,
    PURPLE,
    RED,
    RESET,
    YELLOW,
    ask_port,
    ask_target,
    clear_output_area,
    print_module_header,
)

USER_AGENT = "CTF-Helper/1.0"
DEFAULT_TIMEOUT = 10
DEFAULT_MAX_BYTES = 65536
DEFAULT_TLS_PORT = 443
MAX_DISPLAY_LINES = 80

SECURITY_HEADERS: tuple[str, ...] = (
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
)

_DISALLOWED_SCHEMES: tuple[str, ...] = (
    "javascript:",
    "data:",
    "file:",
    "ftp:",
    "vbscript:",
)


def normalize_http_url(url: str) -> str:
    """
    URL boşluklarını temizler, şema yoksa http:// (:443 ile bitiyorsa https://) ekler.
    Yalnızca http ve https şemalarını kabul eder; aksi halde ValueError fırlatır.
    """
    cleaned = url.strip()
    if not cleaned:
        raise ValueError("URL boş olamaz.")

    if any(ch in cleaned for ch in ("\r", "\n", "\x00")):
        raise ValueError("URL geçersiz kontrol karakteri içeriyor.")

    if "://" in cleaned:
        candidate = cleaned
    else:
        if cleaned.lower().startswith(_DISALLOWED_SCHEMES):
            raise ValueError(f"Desteklenmeyen URL şeması: {cleaned}")
        authority = cleaned.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        scheme = "https" if authority.endswith(":443") else "http"
        candidate = f"{scheme}://{cleaned}"

    parsed = urllib.parse.urlsplit(candidate)
    scheme_lower = parsed.scheme.lower()
    if scheme_lower not in ("http", "https"):
        raise ValueError(f"Yalnızca http ve https şemaları desteklenir: {parsed.scheme or '(boş)'}")
    if not parsed.hostname:
        raise ValueError(f"Geçersiz URL (sunucu adı bulunamadı): {url}")

    return urllib.parse.urlunsplit(
        (scheme_lower, parsed.netloc, parsed.path, parsed.query, parsed.fragment)
    )


def _extract_host(raw_host: str) -> str:
    """Kullanıcının girdiği host veya URL'den temiz hostname/IP çıkarır."""
    cleaned = raw_host.strip()
    if not cleaned:
        raise ValueError("Host boş olamaz.")

    if any(ch in cleaned for ch in ("\r", "\n", "\x00")):
        raise ValueError("Host geçersiz kontrol karakteri içeriyor.")

    try:
        ipaddress.ip_address(cleaned)
        return cleaned
    except ValueError:
        pass

    candidate = cleaned if "://" in cleaned else f"https://{cleaned}"
    parsed = urllib.parse.urlsplit(candidate)
    hostname = parsed.hostname
    if not hostname:
        raise ValueError(f"Geçersiz host: {raw_host}")
    return hostname


def _parse_cookie(raw_cookie: str) -> dict[str, object]:
    """Tek bir Set-Cookie başlığını güvenlik bayraklarıyla ayrıştırır."""
    parts = [part.strip() for part in raw_cookie.split(";")]
    attr_parts = parts[1:]

    httponly = False
    secure = False
    samesite: str | None = None

    for attr in attr_parts:
        low = attr.lower()
        if low == "httponly":
            httponly = True
        elif low == "secure":
            secure = True
        elif low.startswith("samesite=") and samesite is None:
            value = attr.split("=", 1)[1].strip()
            samesite = value or None

    return {
        "raw": raw_cookie,
        "httponly": httponly,
        "secure": secure,
        "samesite": samesite,
    }


def _collect_headers(headers_msg: object) -> tuple[dict[str, str], list[str]]:
    """HTTPMessage benzeri nesneden birleştirilmiş başlık sözlüğünü ve tüm Set-Cookie satırlarını döndürür."""
    headers: dict[str, str] = {}
    items = getattr(headers_msg, "items", lambda: [])()
    for key, value in items:
        if key in headers:
            sep = "; " if key.lower() == "set-cookie" else ", "
            headers[key] = f"{headers[key]}{sep}{value}"
        else:
            headers[key] = value

    get_all = getattr(headers_msg, "get_all", None)
    raw_cookies = list(get_all("Set-Cookie") or []) if callable(get_all) else []
    return headers, raw_cookies


def _decode_bytes(data: bytes, headers_msg: object) -> str:
    """Content-Type charset bilgisine göre baytları metne çevirir."""
    charset = None
    get_content_charset = getattr(headers_msg, "get_content_charset", None)
    if callable(get_content_charset):
        charset = get_content_charset()

    if charset:
        try:
            return data.decode(charset, errors="replace")
        except LookupError:
            pass
    return data.decode("utf-8", errors="replace")


def _flatten_x509_name(raw_name: object) -> dict[str, str]:
    """ssl.getpeercert() subject/issuer demetini okunabilir dict yapısına çevirir."""
    result: dict[str, str] = {}
    if not isinstance(raw_name, (tuple, list)):
        return result
    for rdn in raw_name:
        if not isinstance(rdn, (tuple, list)):
            continue
        for pair in rdn:
            if not (isinstance(pair, (tuple, list)) and len(pair) == 2):
                continue
            key, val = str(pair[0]), str(pair[1])
            if key in result:
                result[key] = f"{result[key]}, {val}"
            else:
                result[key] = val
    return result


def inspect_http_headers(url: str, timeout: int = DEFAULT_TIMEOUT) -> dict[str, object]:
    """
    Verilen URL'ye pasif HTTP isteği atar ve başlık/çerez/güvenlik başlığı özetini döndürür.
    HTTPError (403/404/500 vb.) yanıtlarının başlıkları da okunur.
    """
    normalized_url = normalize_http_url(url)
    req = urllib.request.Request(normalized_url, headers={"User-Agent": USER_AGENT})

    resp = None
    try:
        resp = urllib.request.urlopen(req, timeout=timeout)
        status = getattr(resp, "status", None)
        if status is None:
            status = resp.getcode()
        final_url = resp.geturl()
        headers_msg = resp.headers
    except urllib.error.HTTPError as exc:
        try:
            status = exc.code
            final_url = exc.geturl() or normalized_url
            headers_msg = exc.headers
        finally:
            try:
                exc.close()
            except OSError:
                pass
    finally:
        if resp is not None:
            try:
                resp.close()
            except OSError:
                pass

    headers, raw_cookies = _collect_headers(headers_msg)
    lower_map = {key.lower(): value for key, value in headers.items()}

    present_security: dict[str, str] = {}
    missing_security: list[str] = []
    for sec_header in SECURITY_HEADERS:
        val = lower_map.get(sec_header.lower())
        if val is not None:
            present_security[sec_header] = val
        else:
            missing_security.append(sec_header)

    return {
        "url": normalized_url,
        "final_url": final_url,
        "status": int(status) if status is not None else None,
        "headers": headers,
        "server": lower_map.get("server"),
        "powered_by": lower_map.get("x-powered-by"),
        "cookies": [_parse_cookie(cookie) for cookie in raw_cookies],
        "present_security_headers": present_security,
        "missing_security_headers": missing_security,
    }


def _fetch_limited(target_url: str, timeout: int, max_bytes: int) -> dict[str, object]:
    """Tek bir kaynağı max_bytes sınırı ile okur; HTTP/ağ hatalarını fırlatmadan raporlar."""
    req = urllib.request.Request(target_url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", None)
            if status is None:
                status = resp.getcode()
            raw = resp.read(max_bytes + 1)
            truncated = len(raw) > max_bytes
            if truncated:
                raw = raw[:max_bytes]
            content = _decode_bytes(raw, resp.headers)
            return {
                "url": target_url,
                "status": int(status) if status is not None else None,
                "content": content,
                "truncated": truncated,
                "error": None,
            }
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read(max_bytes + 1)
            truncated = len(raw) > max_bytes
            if truncated:
                raw = raw[:max_bytes]
            content = _decode_bytes(raw, exc.headers)
            return {
                "url": target_url,
                "status": int(exc.code),
                "content": content,
                "truncated": truncated,
                "error": f"HTTP {exc.code}: {exc.reason}",
            }
        except (OSError, ValueError) as read_exc:
            return {
                "url": target_url,
                "status": int(exc.code),
                "content": "",
                "truncated": False,
                "error": f"HTTP {exc.code}: {read_exc}",
            }
        finally:
            try:
                exc.close()
            except OSError:
                pass
    except urllib.error.URLError as exc:
        return {
            "url": target_url,
            "status": None,
            "content": "",
            "truncated": False,
            "error": str(exc.reason),
        }
    except (TimeoutError, socket.timeout, ssl.SSLError, OSError) as exc:
        return {
            "url": target_url,
            "status": None,
            "content": "",
            "truncated": False,
            "error": str(exc),
        }


def fetch_robots_sitemap(
    url: str,
    timeout: int = DEFAULT_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> dict[str, object]:
    """
    Hedef origin altındaki /robots.txt ve /sitemap.xml dosyalarını max_bytes sınırlı okur.
    404/HTTPError/URLError durumlarını fırlatmadan sonuç sözlüğünde bildirir.
    """
    if max_bytes < 0:
        raise ValueError("max_bytes negatif olamaz.")

    normalized_url = normalize_http_url(url)
    parsed = urllib.parse.urlsplit(normalized_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    robots_url = urllib.parse.urljoin(origin, "/robots.txt")
    sitemap_url = urllib.parse.urljoin(origin, "/sitemap.xml")

    return {
        "robots.txt": _fetch_limited(robots_url, timeout=timeout, max_bytes=max_bytes),
        "sitemap.xml": _fetch_limited(sitemap_url, timeout=timeout, max_bytes=max_bytes),
    }


def inspect_tls_cert(
    host: str,
    port: int = DEFAULT_TLS_PORT,
    timeout: int = DEFAULT_TIMEOUT,
) -> dict[str, object]:
    """
    Hedef sunucudan TLS sertifikası ve bağlantı bilgilerini toplar.
    Kullanıcı URL verirse şema ve path temizlenerek hostname çıkarılır.
    """
    hostname = _extract_host(host)
    if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
        raise ValueError("Port 1-65535 arasında bir tam sayı olmalıdır.")

    context = ssl.create_default_context()
    with socket.create_connection((hostname, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=hostname) as ssock:
            cert = ssock.getpeercert() or {}
            tls_version = ssock.version()
            cipher_info = ssock.cipher()

    san_entries: list[str] = []
    for entry in cert.get("subjectAltName", ()):
        if isinstance(entry, (tuple, list)) and len(entry) == 2:
            kind, value = str(entry[0]), str(entry[1])
            san_entries.append(value if kind == "DNS" else f"{kind}:{value}")

    cipher_text: str | None = None
    if isinstance(cipher_info, tuple) and cipher_info:
        if len(cipher_info) >= 3 and cipher_info[2]:
            cipher_text = f"{cipher_info[0]} ({cipher_info[2]} bit)"
        else:
            cipher_text = str(cipher_info[0])

    return {
        "host": hostname,
        "port": port,
        "subject": _flatten_x509_name(cert.get("subject")),
        "issuer": _flatten_x509_name(cert.get("issuer")),
        "san": san_entries,
        "not_before": cert.get("notBefore"),
        "not_after": cert.get("notAfter"),
        "tls_version": tls_version,
        "cipher": cipher_text,
    }


def _pause_and_clear() -> None:
    """Kullanıcıdan Enter bekler ve ardından çıktı alanını temizler."""
    try:
        input(f"\n{DIM}[Devam etmek için Enter'a basın...]{RESET}")
    except (KeyboardInterrupt, EOFError):
        pass
    clear_output_area()


def _format_name_dict(data: object) -> str:
    """Sertifika subject/issuer sözlüğünü tek satırlık metne dönüştürür."""
    if isinstance(data, dict) and data:
        return ", ".join(f"{k}={v}" for k, v in data.items())
    return str(data) if data else "-"


def _handle_header_analysis() -> None:
    target = ask_target("Hedef URL: ", kind="url")
    try:
        result = inspect_http_headers(target)
    except ValueError as exc:
        print(f"{RED}[!] Geçersiz URL: {exc}{RESET}")
        _pause_and_clear()
        return
    except ssl.SSLError as exc:
        print(f"{RED}[!] SSL/TLS hatası: {exc}{RESET}")
        _pause_and_clear()
        return
    except (TimeoutError, socket.timeout):
        print(f"{RED}[!] İstek zaman aşımına uğradı ({DEFAULT_TIMEOUT} sn).{RESET}")
        _pause_and_clear()
        return
    except urllib.error.URLError as exc:
        print(f"{RED}[!] Bağlantı hatası: {exc.reason}{RESET}")
        _pause_and_clear()
        return
    except OSError as exc:
        print(f"{RED}[!] Ağ/sistem hatası: {exc}{RESET}")
        _pause_and_clear()
        return
    except Exception as exc:
        print(f"{RED}[!] Beklenmeyen hata: {exc}{RESET}")
        _pause_and_clear()
        return

    print(f"\n{BOLD}{PURPLE}=== HTTP Header Analizi ==={RESET}")
    print(f"  {CYAN}İstenen URL:{RESET} {result['url']}")
    if result["final_url"] != result["url"]:
        print(f"  {CYAN}Son URL:{RESET}     {result['final_url']}")
    print(f"  {CYAN}Durum Kodu:{RESET}  {result['status']}")
    print(f"  {CYAN}Server:{RESET}      {result['server'] or '-'}")
    print(f"  {CYAN}X-Powered-By:{RESET} {result['powered_by'] or '-'}")

    present = result["present_security_headers"]
    missing = result["missing_security_headers"]
    print(f"\n{BOLD}Güvenlik Başlıkları:{RESET}")
    if isinstance(present, dict):
        for name, value in present.items():
            print(f"  {GREEN}✓{RESET} {name}: {value}")
    if isinstance(missing, list):
        for name in missing:
            print(f"  {RED}✗{RESET} {name} (eksik)")

    cookies = result["cookies"]
    if isinstance(cookies, list) and cookies:
        print(f"\n{BOLD}Set-Cookie Analizi ({len(cookies)}):{RESET}")
        for cookie in cookies:
            if not isinstance(cookie, dict):
                continue
            flags = [
                f"HttpOnly={'✓' if cookie.get('httponly') else '✗'}",
                f"Secure={'✓' if cookie.get('secure') else '✗'}",
                f"SameSite={cookie.get('samesite') or '-'}",
            ]
            print(f"  {YELLOW}•{RESET} {cookie.get('raw', '')}")
            print(f"    {DIM}[{', '.join(flags)}]{RESET}")

    headers = result["headers"]
    if isinstance(headers, dict) and headers:
        print(f"\n{BOLD}Tüm Yanıt Başlıkları ({len(headers)}):{RESET}")
        for key, value in headers.items():
            print(f"  {DIM}{key}:{RESET} {value}")

    _pause_and_clear()


def _handle_robots_sitemap() -> None:
    target = ask_target("Hedef URL: ", kind="url")
    try:
        results = fetch_robots_sitemap(target)
    except ValueError as exc:
        print(f"{RED}[!] Geçersiz URL: {exc}{RESET}")
        _pause_and_clear()
        return
    except Exception as exc:
        print(f"{RED}[!] Beklenmeyen hata: {exc}{RESET}")
        _pause_and_clear()
        return

    print(f"\n{BOLD}{PURPLE}=== robots.txt & sitemap.xml İnceleme ==={RESET}")
    for name, info in results.items():
        if not isinstance(info, dict):
            continue
        status = info.get("status")
        error = info.get("error")
        content = str(info.get("content") or "")
        truncated = bool(info.get("truncated"))

        print(f"\n{BOLD}{CYAN}[{name}]{RESET} {info.get('url')}")
        print(f"  Durum: {status if status is not None else '-'}")
        if error:
            print(f"  {YELLOW}[!] Hata / Uyarı:{RESET} {error}")
        if content:
            lines = content.splitlines()
            shown = lines[:MAX_DISPLAY_LINES]
            print(f"  {DIM}--- İçerik ---{RESET}")
            for line in shown:
                print(f"  {line}")
            if len(lines) > MAX_DISPLAY_LINES:
                print(f"  {DIM}[... {len(lines) - MAX_DISPLAY_LINES} satır daha gizlendi ...]{RESET}")
            if truncated:
                print(f"  {YELLOW}[Not] Yanıt {DEFAULT_MAX_BYTES} byte sınırında kesildi.{RESET}")
        elif not error:
            print(f"  {DIM}(İçerik boş){RESET}")

    _pause_and_clear()


def _handle_tls_inspect() -> None:
    host = ask_target("Hedef Host veya URL: ", kind="host")
    port_str = ask_port(f"Port (varsayılan {DEFAULT_TLS_PORT}): ", allow_empty=True)
    port = int(port_str) if port_str else DEFAULT_TLS_PORT

    try:
        info = inspect_tls_cert(host, port=port)
    except ValueError as exc:
        print(f"{RED}[!] Geçersiz girdi: {exc}{RESET}")
        _pause_and_clear()
        return
    except ssl.SSLCertVerificationError as exc:
        print(f"{RED}[!] TLS sertifika doğrulama hatası: {exc}{RESET}")
        _pause_and_clear()
        return
    except ssl.SSLError as exc:
        print(f"{RED}[!] SSL/TLS hatası: {exc}{RESET}")
        _pause_and_clear()
        return
    except socket.gaierror as exc:
        print(f"{RED}[!] Host adı çözümlenemedi ({host}): {exc}{RESET}")
        _pause_and_clear()
        return
    except ConnectionRefusedError:
        print(f"{RED}[!] Bağlantı reddedildi ({host}:{port}).{RESET}")
        _pause_and_clear()
        return
    except (TimeoutError, socket.timeout):
        print(f"{RED}[!] TLS bağlantısı zaman aşımına uğradı ({DEFAULT_TIMEOUT} sn).{RESET}")
        _pause_and_clear()
        return
    except OSError as exc:
        print(f"{RED}[!] Ağ/sistem hatası: {exc}{RESET}")
        _pause_and_clear()
        return
    except Exception as exc:
        print(f"{RED}[!] Beklenmeyen hata: {exc}{RESET}")
        _pause_and_clear()
        return

    print(f"\n{BOLD}{PURPLE}=== TLS Sertifika Bilgileri ==={RESET}")
    print(f"  {CYAN}Hedef:{RESET}       {info['host']}:{info['port']}")
    print(f"  {CYAN}TLS Sürümü:{RESET}  {info['tls_version'] or '-'}")
    print(f"  {CYAN}Şifreleme:{RESET}   {info['cipher'] or '-'}")
    print(f"  {CYAN}Subject:{RESET}     {_format_name_dict(info['subject'])}")
    print(f"  {CYAN}Issuer:{RESET}      {_format_name_dict(info['issuer'])}")
    print(f"  {CYAN}Başlangıç:{RESET}   {info['not_before'] or '-'}")
    print(f"  {CYAN}Bitiş:{RESET}       {info['not_after'] or '-'}")
    san = info["san"]
    if isinstance(san, list) and san:
        print(f"  {CYAN}SAN ({len(san)}):{RESET}     {', '.join(san)}")
    else:
        print(f"  {CYAN}SAN:{RESET}         -")

    _pause_and_clear()


def run() -> None:
    """Web/TLS pasif inceleme alt menüsünü çalıştırır."""
    options = [
        ("1", "HTTP Header & Güvenlik Başlıkları Analizi"),
        ("2", "robots.txt & sitemap.xml İnceleme"),
        ("3", "HTTPS / TLS Sertifika İnceleme"),
    ]
    while True:
        print_module_header(
            category_title="Web Header & TLS İnceleyici",
            description="Pasif HTTP başlıkları, güvenlik başlıkları, robots.txt/sitemap.xml ve TLS sertifika analizi.",
            options=options,
        )
        try:
            choice = input("Seçim (ID): ").strip().lower()
        except (KeyboardInterrupt, EOFError):
            print()
            return

        if choice in ("0", "q"):
            return
        if choice == "1":
            _handle_header_analysis()
        elif choice == "2":
            _handle_robots_sitemap()
        elif choice == "3":
            _handle_tls_inspect()
        else:
            print(f"{RED}[!] Geçersiz ID{RESET}")
