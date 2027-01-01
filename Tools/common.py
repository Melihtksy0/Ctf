"""
Ortak yardımcı fonksiyonlar, ANSI renk sabitleri ve modül şablonu yardımcıları.
Tüm Tools/*.py modülleri bu dosyadaki ortak işlevleri kullanır.
"""

from __future__ import annotations

import datetime
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import platform
import shlex
import shutil
import socket
import struct
import subprocess
import sys
import threading

try:
    import fcntl
except ImportError:
    fcntl = None

from Tools._catalog import (
    APT_PACKAGES as _APT_PACKAGES,
    EXPECTED_WORDLISTS,
    INTERACTIVE_TOOLS as _INTERACTIVE_TOOLS,
    PASS_WORDLISTS,
    REQUIRED_TOOLS,
    SYSTEM_WORDLIST_DIRS,
)

# Proje kök dizini ve Wordlist klasörü (çalışma dizininden bağımsız)
BASE_DIR = Path(__file__).resolve().parent.parent
WORDLIST_DIR = BASE_DIR / "Wordlist"
HISTORY_LOG_PATH = BASE_DIR / "ctf_history.log"
SESSIONS_DIR = BASE_DIR / "sessions"
OUTPUTS_DIR = BASE_DIR / "outputs"
CONFIG_PATH = Path.home() / ".config" / "ctf-helper" / "config.json"

# Oturum boyunca tür bazlı son girilen hedef hafızası (geriye dönük uyum için _LAST_TARGET korunur)
_LAST_TARGET: str = ""
_LAST_TARGETS: dict[str, str] = {}

# Çalıştırma modları, özel wordlist klasörü ve aktif CTF oturumu durumu
_DRY_RUN: bool = False
_PREVIEW_MODE: bool = False
_SAVE_OUTPUT: bool = False
_CUSTOM_WORDLIST_DIR: Path | None = None
_ACTIVE_SESSION: tuple[str, Path] | None = None

# ANSI Renk Kodları
PURPLE = "\033[95m"
CYAN = "\033[96m"
YELLOW = "\033[93m"
GREEN = "\033[92m"
RED = "\033[91m"
BOLD = "\033[1m"
DIM = "\033[2m"
RESET = "\033[0m"


def enable_ansi() -> None:
    """Windows terminalinde ANSI escape kodlarını etkinleştirir."""
    if os.name == "nt":
        os.system("")


def save_cursor() -> None:
    """Geriye dönük uyumluluk için korunur (ekran yenileme artık güvenli tam temizleme kullanır)."""
    return None


def clear_output_area() -> None:
    """Terminal ekranını güvenli şekilde temizler (kaydırma/yeniden boyutlandırma bozulmasını önler)."""
    if os.name == "nt":
        os.system("cls")
    else:
        sys.stdout.write("\033[2J\033[H")
        sys.stdout.flush()


def is_root() -> bool:
    """POSIX sistemlerde root yetkisi olup olmadığını döndürür (Windows'ta True döner)."""
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None:
        return True
    return geteuid() == 0


def fix_ownership(path: Path) -> None:
    """sudo altında oluşturulan dosya/dizin sahipliğini çağıran kullanıcıya (SUDO_UID/GID) aktarır."""
    if os.name == "nt" or not is_root():
        return
    chown = getattr(os, "chown", None)
    if chown is None:
        return
    uid_str = os.environ.get("SUDO_UID")
    gid_str = os.environ.get("SUDO_GID")
    if not uid_str or not gid_str:
        return
    try:
        chown(path, int(uid_str), int(gid_str))
    except (OSError, ValueError):
        return


def _clean_path(raw: str) -> str:
    """Baş/sondaki tırnakları temizler ve ~ (home) yolunu genişletir."""
    cleaned = raw.strip()
    if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in ('"', "'"):
        cleaned = cleaned[1:-1].strip()
    return os.path.expanduser(cleaned)


def check_tool_installed(tool_name: str) -> bool:
    """Harici aracın sistemde kurulu olup olmadığını PATH üzerinden kontrol eder."""
    if not tool_name or not tool_name.strip():
        print(f"{RED}[!] Araç sistemde kurulu değil veya PATH içinde bulunamadı: {tool_name}{RESET}")
        return False
    if shutil.which(tool_name) is None:
        print(f"{RED}[!] Araç sistemde kurulu değil veya PATH içinde bulunamadı: {tool_name}{RESET}")
        return False
    return True


def warn_if_tool_missing(tool_name: str) -> str | None:
    """Araç PATH içinde yoksa bloklamadan Türkçe uyarı metni döndürür, varsa None döner."""
    if not tool_name or not tool_name.strip() or shutil.which(tool_name) is None:
        return f"Araç sistemde kurulu değil veya PATH içinde bulunamadı: {tool_name}"
    return None


def _is_nonempty_existing(path: Path | str) -> tuple[bool, int]:
    """Dosyanın varlığını ve boyutunu yalnızca metadata (exists/stat) ile kontrol eder."""
    try:
        if os.path.exists(path):
            size = int(os.stat(path).st_size)
            return size > 0, size
    except OSError:
        return False, 0
    return False, 0


def check_wordlist_health(
    wordlist_dir: Path | None = None,
    system_dirs: list[Path] | None = None,
) -> list[dict[str, object]]:
    """Beklenen wordlist dosyalarının durumunu yalnızca metadata (exists/stat) ile kontrol eder."""
    base_dir = Path(wordlist_dir) if wordlist_dir is not None else WORDLIST_DIR
    search_dirs = system_dirs if system_dirs is not None else SYSTEM_WORDLIST_DIRS
    results: list[dict[str, object]] = []

    for name in EXPECTED_WORDLISTS:
        target = base_dir / name
        gz_target = base_dir / f"{name}.gz"
        status = "missing"
        size = 0
        fallback_path: str | None = None
        try:
            if os.path.exists(target):
                size = int(os.stat(target).st_size)
                status = "ok" if size > 0 else "empty"
            elif os.path.exists(gz_target):
                gz_size = int(os.stat(gz_target).st_size)
                if gz_size > 0:
                    status = "gz_only"
                    size = gz_size
                else:
                    status = "missing"
                    size = 0
        except OSError:
            status = "missing"
            size = 0

        if status == "missing":
            for sys_dir in search_dirs:
                sys_path = Path(sys_dir) / name
                ok, sys_size = _is_nonempty_existing(sys_path)
                if ok:
                    status = "system_fallback"
                    size = sys_size
                    fallback_path = str(sys_path)
                    break

        entry: dict[str, object] = {"name": name, "status": status, "size": size}
        if fallback_path is not None:
            entry["path"] = fallback_path
        results.append(entry)

    return results


def print_tool_status() -> None:
    """Sistem bilgisi, araç kurulum tablosu, apt önerisi ve wordlist sağlık özetini yazdırır."""
    print(f"\n{BOLD}{PURPLE}=== Araç Kurulum Kontrolü ==={RESET}")
    os_info = f"{platform.system()} {platform.release()}".strip()
    py_ver = platform.python_version()
    if os.name == "nt":
        priv_info = "Windows (root kontrolü uygulanmaz)"
    elif is_root():
        priv_info = f"{GREEN}root / sudo aktif{RESET}"
    else:
        priv_info = f"{YELLOW}standart kullanıcı (bazı taramalar için sudo önerilir){RESET}"
    print(f"  {CYAN}Sistem:{RESET} {os_info} | {CYAN}Python:{RESET} {py_ver} | {CYAN}Yetki:{RESET} {priv_info}")
    print("-" * 60)

    installed = 0
    total = len(REQUIRED_TOOLS)
    missing_pkgs: list[str] = []
    for tool_name, description in REQUIRED_TOOLS:
        if shutil.which(tool_name) is not None:
            installed += 1
            print(f"  {GREEN}✓{RESET} {tool_name:<18} {DIM}{description}{RESET}")
        else:
            print(f"  {RED}✗{RESET} {tool_name:<18} {DIM}{description}{RESET}")
            pkg = _APT_PACKAGES.get(tool_name)
            if pkg and pkg not in missing_pkgs:
                missing_pkgs.append(pkg)

    print("-" * 60)
    color = GREEN if installed == total else YELLOW
    print(f"{color}{BOLD}Özet: {installed} / {total} araç kurulu.{RESET}")
    if missing_pkgs:
        print(f"{CYAN}Kali/Debian için kurulum önerisi:{RESET}")
        print(f"  sudo apt install -y {' '.join(missing_pkgs)}")
        if "stegcracker" in missing_pkgs:
            print(f"  {DIM}[Not] stegcracker apt'ta yoksa: pipx install stegcracker (veya stegseek alternatifi){RESET}")
        if "netcat-traditional" in missing_pkgs:
            print(f"  {DIM}[Not] nc için netcat-openbsd veya netcat-traditional paketlerinden biri kullanılabilir.{RESET}")

    wl_results = check_wordlist_health()
    wl_ok = sum(1 for item in wl_results if item["status"] in ("ok", "system_fallback"))
    wl_total = len(wl_results)
    wl_color = GREEN if wl_ok == wl_total else YELLOW
    print(f"\n{BOLD}{PURPLE}=== Wordlist Sağlık Kontrolü ==={RESET}")
    print(f"{wl_color}{BOLD}Wordlist: {wl_ok} / {wl_total} hazır.{RESET}")
    for item in wl_results:
        status = item["status"]
        name = item["name"]
        if status == "system_fallback":
            print(f"  {GREEN}✓{RESET} {name} (sistem: {item.get('path', '')})")
        elif status == "gz_only":
            print(f"  {YELLOW}[!]{RESET} {name} (yalnızca .gz mevcut) -> gunzip -k {WORDLIST_DIR / f'{name}.gz'}")
        elif status == "empty":
            print(f"  {RED}[!]{RESET} {name} (boş: 0 byte)")
        elif status == "missing":
            print(f"  {RED}[!]{RESET} {name} (eksik)")


def get_last_target(kind: str = "host") -> str:
    """Oturumda belirtilen tür için son girilen hedef değerini döndürür."""
    return _LAST_TARGETS.get(kind, _LAST_TARGET if kind == "host" else "")


def set_last_target(value: str, kind: str = "host") -> None:
    """Oturum hedef hafızasını belirtilen tür için günceller."""
    global _LAST_TARGET
    cleaned = value.strip()
    if cleaned:
        _LAST_TARGETS[kind] = cleaned
    else:
        _LAST_TARGETS.pop(kind, None)
    if kind == "host":
        _LAST_TARGET = cleaned


def _get_interface_ip(ifname: str) -> str | None:
    """POSIX/Linux üzerinde fcntl.ioctl (SIOCGIFADDR) ile arayüz IPv4 adresini okur."""
    if fcntl is None or os.name == "nt":
        return None
    sock: socket.socket | None = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        packed = struct.pack("256s", ifname[:15].encode("utf-8"))
        res = fcntl.ioctl(sock.fileno(), 0x8915, packed)  # SIOCGIFADDR
        return socket.inet_ntoa(res[20:24])
    except (OSError, ValueError):
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def detect_local_ip() -> str | None:
    """Yerel ağ IP adresini önce Linux VPN arayüzlerinden (tun0/tap0), yoksa UDP socket ile tespit eder."""
    if os.name != "nt":
        for ifname in ("tun0", "tap0"):
            vpn_ip = _get_interface_ip(ifname)
            if vpn_ip:
                return vpn_ip
    sock: socket.socket | None = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except OSError:
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def is_dry_run() -> bool:
    """Dry-run modunun etkin olup olmadığını döndürür."""
    return _DRY_RUN


def set_dry_run(enabled: bool) -> None:
    """Dry-run modunu açar veya kapatır."""
    global _DRY_RUN
    _DRY_RUN = bool(enabled)


def is_preview_mode() -> bool:
    """Komut çalıştırma öncesi onay (önizleme) modunun etkin olup olmadığını döndürür."""
    return _PREVIEW_MODE


def set_preview_mode(enabled: bool) -> None:
    """Komut çalıştırma öncesi onay (önizleme) modunu açar veya kapatır."""
    global _PREVIEW_MODE
    _PREVIEW_MODE = bool(enabled)


def is_save_output() -> bool:
    """Araç çıktılarının dosyaya kaydedilmesi modunun etkin olup olmadığını döndürür."""
    return _SAVE_OUTPUT


def set_save_output(enabled: bool) -> None:
    """Araç çıktılarının dosyaya kaydedilmesi modunu açar veya kapatır."""
    global _SAVE_OUTPUT
    _SAVE_OUTPUT = bool(enabled)


def get_custom_wordlist_dir() -> Path | None:
    """Kullanıcının ayarladığı özel wordlist klasörünü döndürür; yoksa None döner."""
    return _CUSTOM_WORDLIST_DIR


def set_custom_wordlist_dir(path: str | Path | None) -> None:
    """Özel wordlist klasörünü ayarlar veya None/boş değer ile temizler."""
    global _CUSTOM_WORDLIST_DIR
    if path is None:
        _CUSTOM_WORDLIST_DIR = None
        return
    cleaned = _clean_path(str(path))
    if not cleaned:
        _CUSTOM_WORDLIST_DIR = None
        return
    _CUSTOM_WORDLIST_DIR = Path(cleaned)


def load_user_config(path: Path | None = None) -> dict[str, object]:
    """Kullanıcı yapılandırmasını JSON dosyasından okur; yoksa/bozuksa {} döndürür."""
    cfg_path = Path(path) if path is not None else CONFIG_PATH
    try:
        with open(cfg_path, "r", encoding="utf-8") as cfg_file:
            data = json.load(cfg_file)
    except (FileNotFoundError, json.JSONDecodeError, ValueError, OSError):
        return {}
    if not isinstance(data, dict):
        return {}
    return data


def save_user_config(
    data: dict[str, object] | None = None,
    path: Path | None = None,
) -> bool:
    """Kullanıcı yapılandırmasını JSON dosyasına kaydeder; hata durumunda False döndürür."""
    cfg_path = Path(path) if path is not None else CONFIG_PATH
    if data is None:
        payload: dict[str, object] = {
            "dry_run": is_dry_run(),
            "preview_mode": is_preview_mode(),
            "save_output": is_save_output(),
            "custom_wordlist_dir": str(_CUSTOM_WORDLIST_DIR) if _CUSTOM_WORDLIST_DIR is not None else None,
        }
    else:
        payload = dict(data)
    try:
        parent_existed = cfg_path.parent.exists()
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        if not parent_existed:
            fix_ownership(cfg_path.parent)
        with open(cfg_path, "w", encoding="utf-8") as cfg_file:
            json.dump(payload, cfg_file, indent=2, ensure_ascii=False)
        fix_ownership(cfg_path)
        return True
    except (OSError, TypeError, ValueError):
        return False


def apply_user_config(config: dict[str, object]) -> None:
    """Yüklenen yapılandırma sözlüğünü güvenli tip kontrolüyle mevcut ayarlara uygular."""
    if not isinstance(config, dict):
        return
    dry_run = config.get("dry_run")
    if isinstance(dry_run, bool):
        set_dry_run(dry_run)
    preview_mode = config.get("preview_mode")
    if isinstance(preview_mode, bool):
        set_preview_mode(preview_mode)
    save_output = config.get("save_output")
    if isinstance(save_output, bool):
        set_save_output(save_output)
    if "custom_wordlist_dir" in config:
        custom_dir = config.get("custom_wordlist_dir")
        if custom_dir is None or isinstance(custom_dir, str):
            set_custom_wordlist_dir(custom_dir)


def get_outputs_dir() -> Path:
    """Aktif oturum varsa oturumun outputs/ dizinini, yoksa genel OUTPUTS_DIR yolunu döndürür."""
    if _ACTIVE_SESSION is not None:
        return _ACTIVE_SESSION[1] / "outputs"
    return OUTPUTS_DIR


def get_active_session() -> tuple[str, Path] | None:
    """Aktif CTF oturumunun (ad, dizin) çiftini döndürür; yoksa None döner."""
    return _ACTIVE_SESSION


def set_active_session(name: str | None, session_dir: Path | None = None) -> None:
    """Aktif CTF oturumunu ayarlar veya None verilerek kapatır."""
    global _ACTIVE_SESSION
    if name is None or not name.strip():
        _ACTIVE_SESSION = None
        return
    clean_name = name.strip()
    target_dir = Path(session_dir) if session_dir is not None else (SESSIONS_DIR / clean_name)
    _ACTIVE_SESSION = (clean_name, target_dir)


def get_history_log_path() -> Path:
    """Aktif oturum varsa oturumun history.log yolunu, yoksa varsayılan yolu döndürür."""
    if _ACTIVE_SESSION is not None:
        return _ACTIVE_SESSION[1] / "history.log"
    return HISTORY_LOG_PATH


def read_history_lines(limit: int = 20) -> list[str]:
    """Geçmiş dosyasından son `limit` boş olmayan satırı döndürür."""
    if limit <= 0:
        return []
    log_path = get_history_log_path()
    try:
        with open(log_path, "r", encoding="utf-8", errors="replace") as log_file:
            lines = [line.rstrip("\r\n") for line in log_file if line.strip()]
        return lines[-limit:]
    except OSError:
        return []


def log_command(display_cmd: str, returncode: int | None = None) -> None:
    """Çalıştırılan komutu zaman damgası ve çıkış koduyla geçmiş dosyasına ekler."""
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    rc_text = str(returncode) if returncode is not None else "?"
    line = f"[{timestamp}] [rc={rc_text}] {display_cmd}\n"
    log_path = get_history_log_path()
    try:
        parent_existed = log_path.parent.exists()
        log_path.parent.mkdir(parents=True, exist_ok=True)
        if not parent_existed:
            fix_ownership(log_path.parent)
        with open(log_path, "a", encoding="utf-8") as log_file:
            log_file.write(line)
        fix_ownership(log_path)
    except OSError:
        return


def resolve_wordlist_path(path_str: str) -> str | None:
    """
    Verilen wordlist yolunu doğrular (.gz, eksik dosya ve 0 byte kontrolü dahil).
    Geçerliyse yolu döndürür, değilse açıklayıcı uyarı basıp None döner.
    """
    resolved = _clean_path(path_str)

    try:
        if resolved.endswith(".gz"):
            unpacked = resolved[:-3]
            if not os.path.exists(resolved):
                print(f"{RED}[!] Wordlist bulunamadı: {resolved}{RESET}")
                return None
            if os.path.getsize(resolved) == 0:
                print(f"{RED}[!] Wordlist boş (0 byte): {resolved}{RESET}")
                return None
            if os.path.exists(unpacked) and os.path.getsize(unpacked) > 0:
                print(f"{YELLOW}[Not] {resolved} sıkıştırılmış; açılmış sürüm kullanılıyor: {unpacked}{RESET}")
                return unpacked
            print(
                f"{YELLOW}[!] Seçilen wordlist sıkıştırılmış (.gz). "
                f"Kullanmadan önce açın: gunzip -k {resolved}{RESET}"
            )
            return None

        gz_path = f"{resolved}.gz"
        if not os.path.exists(resolved):
            if os.path.exists(gz_path) and os.path.getsize(gz_path) > 0:
                print(
                    f"{YELLOW}[!] Sıkıştırılmış wordlist bulundu ({gz_path}) ancak açılmış hali yok. "
                    f"Kullanmadan önce açın: gunzip -k {gz_path}{RESET}"
                )
            else:
                print(f"{RED}[!] Wordlist bulunamadı: {resolved}{RESET}")
            return None

        if os.path.getsize(resolved) == 0:
            print(f"{RED}[!] Wordlist boş (0 byte): {resolved}{RESET}")
            return None
    except PermissionError as exc:
        target = exc.filename or resolved
        print(f"{RED}[!] Wordlist dosyasına erişim izni yok: {target}{RESET}")
        return None
    except OSError as exc:
        target = exc.filename or resolved
        print(f"{RED}[!] Wordlist kontrol edilirken sistem hatası oluştu ({target}): {exc}{RESET}")
        return None

    return resolved


def wordlist_ref(filename: str) -> str | None:
    """
    Wordlist dosyasını şu sırayla arar (yalnızca metadata kontrolü yapar):
    1) Özel wordlist klasörü (_CUSTOM_WORDLIST_DIR)
    2) Proje Wordlist/ klasörü (WORDLIST_DIR)
    3) Sistem fallback dizinleri (SYSTEM_WORDLIST_DIRS)
    4) Hiçbirinde bulunamazsa standart uyarı/hata için resolve_wordlist_path().
    """
    if _CUSTOM_WORDLIST_DIR is not None:
        custom_target = _CUSTOM_WORDLIST_DIR / filename
        ok, _ = _is_nonempty_existing(custom_target)
        if ok:
            return str(custom_target)

    local_target = WORDLIST_DIR / filename
    ok, _ = _is_nonempty_existing(local_target)
    if ok:
        return str(local_target)

    gz_hint_path: Path | None = None
    for sys_dir in SYSTEM_WORDLIST_DIRS:
        sys_target = Path(sys_dir) / filename
        ok, _ = _is_nonempty_existing(sys_target)
        if ok:
            print(f"{CYAN}[Not] Sistem wordlist kullanılıyor: {sys_target}{RESET}")
            return str(sys_target)
        if gz_hint_path is None:
            sys_gz = Path(sys_dir) / f"{filename}.gz"
            gz_ok, _ = _is_nonempty_existing(sys_gz)
            if gz_ok:
                gz_hint_path = sys_gz

    if gz_hint_path is not None:
        print(
            f"{YELLOW}[!] Sistem wordlist sıkıştırılmış ({gz_hint_path}). "
            f"Kullanmadan önce açın: gunzip -k {gz_hint_path}{RESET}"
        )
        return None

    return resolve_wordlist_path(str(local_target))


def ask_user_option(single_flag: str, list_flag: str) -> tuple[str, str] | None:
    """Tek kullanıcı adı veya kullanıcı listesi seçimi yapar (0 ile iptal)."""
    print(f"\n{BOLD}{PURPLE}--- Kullanıcı Adı / Liste Seçimi ---{RESET}")
    print(f"  {GREEN}1{RESET} - Tek kullanıcı adı gir ({single_flag})")
    print(f"  {GREEN}2{RESET} - Wordlist/top-usernames-shortlist.txt ({list_flag})")
    print(f"  {RED}0{RESET} - Geri")

    while True:
        choice = input("Seçim (ID): ").strip().lower()
        if choice in ("0", "q"):
            return None
        if choice == "1":
            username = ask_non_empty("Kullanıcı adı: ")
            return single_flag, username
        if choice == "2":
            wl = wordlist_ref("top-usernames-shortlist.txt")
            if wl is None:
                continue
            return list_flag, wl
        print(f"{RED}[!] Geçersiz ID{RESET}")


def ask_pass_wordlist() -> str | None:
    """Şifre wordlist'i seçimi yapar (0 ile iptal)."""
    print(f"\n{BOLD}{PURPLE}--- Şifre Wordlist Seçimi (-P) ---{RESET}")
    for pid, pname in PASS_WORDLISTS:
        print(f"  {GREEN}{pid}{RESET} - Wordlist/{pname}")
    print(f"  {RED}0{RESET} - Geri")

    pass_map = dict(PASS_WORDLISTS)
    while True:
        choice = input("Şifre Listesi (ID): ").strip().lower()
        if choice in ("0", "q"):
            return None
        if choice in pass_map:
            wl = wordlist_ref(pass_map[choice])
            if wl is None:
                continue
            return wl
        print(f"{RED}[!] Geçersiz ID{RESET}")


def ask_target(prompt_text: str, kind: str = "host") -> str:
    """
    Oturum hedef hafızasını tür bazlı (host/ip/url) kullanan girdi istemi.
    Son hedef kayıtlıysa istemde [<last>] varsayılanı gösterilir ve boş Enter'da kullanılır.
    """
    while True:
        last = get_last_target(kind)
        if last:
            if prompt_text.endswith(": "):
                prompt = f"{prompt_text[:-2]} [{last}]: "
            elif prompt_text.endswith(":"):
                prompt = f"{prompt_text[:-1]} [{last}]: "
            else:
                prompt = f"{prompt_text} [{last}] "
        else:
            prompt = prompt_text

        value = input(prompt).strip()
        if value:
            set_last_target(value, kind=kind)
            return value
        if last:
            return last
        print(f"{RED}[!] Bu alan boş bırakılamaz.{RESET}")


def ask_port(prompt_text: str, allow_empty: bool = False) -> str:
    """1-65535 aralığında yalnızca ASCII rakam kabul eden ortak port istemi."""
    while True:
        value = input(prompt_text).strip()
        if not value:
            if allow_empty:
                return ""
            print(f"{RED}[!] Bu alan boş bırakılamaz.{RESET}")
            continue
        if value.isascii() and value.isdigit():
            port = int(value)
            if 1 <= port <= 65535:
                return str(port)
        print(f"{RED}[!] Geçersiz port numarası. 1-65535 arasında sayısal bir değer girin.{RESET}")


def ask_non_empty(prompt_text: str) -> str:
    """
    Boş alan kontrolü yapan girdi istemi.
    IP/URL/format doğrulaması yapmaz; girdi doğrudan araca iletilir.
    """
    while True:
        value = input(prompt_text).strip()
        if value:
            return value
        print(f"{RED}[!] Bu alan boş bırakılamaz.{RESET}")


def ask_file_path(prompt_text: str, must_exist: bool = True) -> str:
    """
    Dosya yolu istemi. Çevre tırnaklarını temizler, ~ yolunu genişletir
    ve must_exist=True ise dosyanın mevcut olduğunu doğrular.
    """
    while True:
        raw = input(prompt_text).strip()
        if not raw:
            print(f"{RED}[!] Bu alan boş bırakılamaz.{RESET}")
            continue
        path = _clean_path(raw)
        if must_exist:
            try:
                file_exists = os.path.isfile(path)
            except PermissionError:
                print(f"{RED}[!] Dosyaya erişim izni yok: {path}{RESET}")
                continue
            except OSError as exc:
                print(f"{RED}[!] Dosya kontrol edilirken sistem hatası oluştu ({path}): {exc}{RESET}")
                continue
            if not file_exists:
                print(f"{RED}[!] Dosya bulunamadı: {path}{RESET}")
                continue
        return path


def ask_optional(prompt_text: str) -> str:
    """Opsiyonel girdi istemi (boş bırakılabilir)."""
    return input(prompt_text).strip()


def print_module_header(
    category_title: str,
    description: str,
    options: list[tuple[str, str]],
    warning: str | None = None,
    tool_bin: str | None = None,
) -> None:
    """
    Her Tools/*.py modülü için ortak şablonu ekrana basar:
    [varsa ⚠ risk uyarısı] -> [varsa eksik araç uyarısı] -> [kısa açıklama] ->
    [kategori başlığı] -> [ID listesi + parametre açıklamaları] -> [0-Geri]
    """
    print()
    if warning:
        print(f"{YELLOW}{BOLD}⚠ UYARI: {warning}{RESET}")
    if tool_bin:
        missing_msg = warn_if_tool_missing(tool_bin)
        if missing_msg:
            print(f"{YELLOW}[!] {missing_msg}{RESET}")
    print(f"{CYAN}{description}{RESET}")
    print(f"{BOLD}{PURPLE}=== {category_title} ==={RESET}")
    for opt_id, opt_desc in options:
        print(f"  {GREEN}{opt_id}{RESET} - {opt_desc}")
    print(f"  {RED}0 / q{RESET} - Geri (Ana Menü)")
    print("-" * 60)


def _pause_and_clear() -> None:
    """Kullanıcıdan Enter bekler (ekran temizliği dış menü döngüsünde tek sefer yapılır)."""
    try:
        input(f"\n{DIM}[Devam etmek için Enter'a basın...]{RESET}")
    except (KeyboardInterrupt, EOFError):
        pass


def _strip_outer_quotes(token: str) -> str:
    """Eşleşen baş/son tırnaklarını kaldırır."""
    if len(token) >= 2 and token[0] == token[-1] and token[0] in ('"', "'"):
        return token[1:-1]
    return token


def _path_stem(raw: str) -> str:
    """İşletim sisteminden bağımsız (WindowsPath/PosixPath örneklemeden) dosya kök adını döndürür."""
    if os.name == "nt" or "\\" in raw:
        return PureWindowsPath(raw).stem
    return PurePosixPath(raw).stem


def _sanitize_cmd_for_log(exec_cmd: list[str] | str, stdout_path: str | None) -> str:
    """Hassas parola argümanlarını (steghide -p, weevely) log için maskeler."""
    if isinstance(exec_cmd, list):
        safe_parts = list(exec_cmd)
        if safe_parts:
            tool = _path_stem(safe_parts[0]).lower()
            if tool == "steghide":
                for idx, part in enumerate(safe_parts[:-1]):
                    if part == "-p":
                        safe_parts[idx + 1] = "***"
            elif tool == "weevely":
                if len(safe_parts) >= 4 and safe_parts[1] == "generate":
                    safe_parts[2] = "***"
                elif len(safe_parts) >= 3 and safe_parts[1] != "generate":
                    safe_parts[2] = "***"
        log_cmd = " ".join(shlex.quote(part) for part in safe_parts)
    else:
        log_cmd = str(exec_cmd)

    if stdout_path:
        log_cmd = f"{log_cmd} > {shlex.quote(stdout_path)}"
    return log_cmd


def _extract_tool_stem(exec_cmd: list[str] | str) -> str:
    """Komut başlığından dosya adı için güvenli kısa araç adını çıkarır."""
    raw = ""
    if isinstance(exec_cmd, list) and exec_cmd and isinstance(exec_cmd[0], str):
        raw = _path_stem(exec_cmd[0]).lower()
    safe = "".join(ch if (ch.isalnum() or ch in ("-", "_")) else "_" for ch in raw).strip("_")
    return safe or "cmd"


def _run_with_tee(
    exec_cmd: list[str] | str,
    log_path: Path,
    timeout: int | float | None = None,
) -> tuple[int | None, bool, bool]:
    """Komut çıktısını hem ekrana hem dosyaya canlı yazar; (rc, timed_out, interrupted) döndürür."""
    proc = subprocess.Popen(
        exec_cmd,
        shell=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
    )
    timed_out = threading.Event()
    timer: threading.Timer | None = None
    if timeout is not None:
        def _on_timeout() -> None:
            timed_out.set()
            try:
                proc.kill()
            except OSError:
                pass

        timer = threading.Timer(float(timeout), _on_timeout)
        timer.daemon = True
        timer.start()

    interrupted = False
    rc: int | None = None
    tee_file = None
    try:
        tee_file = open(log_path, "w", encoding="utf-8", errors="replace")
        if proc.stdout is not None:
            for line in proc.stdout:
                sys.stdout.write(line)
                sys.stdout.flush()
                tee_file.write(line)
        proc.wait()
        if not timed_out.is_set():
            rc = proc.returncode
    except KeyboardInterrupt:
        interrupted = True
        try:
            proc.terminate()
            proc.wait(timeout=2)
        except (subprocess.TimeoutExpired, OSError):
            try:
                proc.kill()
                proc.wait(timeout=2)
            except (subprocess.TimeoutExpired, OSError):
                pass
    finally:
        if timer is not None:
            timer.cancel()
        if proc.stdout is not None:
            try:
                proc.stdout.close()
            except OSError:
                pass
        if tee_file is not None:
            try:
                tee_file.flush()
                tee_file.close()
            except OSError:
                pass
        if log_path.exists():
            fix_ownership(log_path)

    return rc, timed_out.is_set(), interrupted


def run_command(
    cmd: list[str] | str,
    param_notes: str | None = None,
    shell: bool = False,
    post_note: str | None = None,
    stdout_path: str | None = None,
    timeout: int | float | None = None,
    interactive: bool = False,
) -> None:
    """
    Verilen komutu ve parametre açıklamasını gösterir, subprocess ile çalıştırır
    ve çıktı sonrası ekranı temizler.
    """
    if param_notes:
        print(f"\n{YELLOW}[Parametre Açıklaması]{RESET}\n{param_notes}")

    if shell:
        print(
            f"\n{YELLOW}[!] Güvenlik nedeniyle shell=True devre dışı bırakıldı; "
            f"komut güvenli şekilde shell=False ile çalıştırılacak.{RESET}"
        )

    exec_cmd: list[str] | str = cmd
    if isinstance(cmd, str):
        try:
            parsed = shlex.split(cmd, posix=(os.name != "nt"))
        except ValueError as exc:
            print(f"{RED}[!] Komut güvenli şekilde ayrıştırılamadı: {exc}{RESET}")
            _pause_and_clear()
            return
        if not parsed:
            print(f"{RED}[!] Çalıştırılacak komut boş.{RESET}")
            _pause_and_clear()
            return
        if os.name == "nt":
            parsed = [_strip_outer_quotes(tok) for tok in parsed]
        exec_cmd = parsed

    if isinstance(exec_cmd, list):
        display_cmd = " ".join(shlex.quote(part) for part in exec_cmd)
    else:
        display_cmd = str(exec_cmd)

    if stdout_path:
        display_cmd = f"{display_cmd} > {shlex.quote(stdout_path)}"

    log_display_cmd = _sanitize_cmd_for_log(exec_cmd, stdout_path)

    print(f"\n{GREEN}[+] Çalıştırılan Komut:{RESET} {BOLD}{display_cmd}{RESET}\n")

    if is_dry_run():
        print(
            f"{CYAN}[DRY-RUN] Simülasyon modu etkin; komut çalıştırılmadı "
            f"(subprocess çağrılmadı, çıktı dosyası oluşturulmadı).{RESET}"
        )
        if post_note:
            print(f"\n{CYAN}{BOLD}[NOT] {post_note}{RESET}")
        _pause_and_clear()
        return

    if is_preview_mode():
        try:
            confirm = input(f"{YELLOW}[Enter: Çalıştır | q: İptal]: {RESET}").strip().lower()
        except (KeyboardInterrupt, EOFError):
            confirm = "q"
        if confirm in ("q", "0", "hayır", "hayir"):
            print(f"{YELLOW}[!] Önizleme modunda komut kullanıcı tarafından iptal edildi.{RESET}")
            _pause_and_clear()
            return

    if isinstance(exec_cmd, list) and exec_cmd and isinstance(exec_cmd[0], str) and exec_cmd[0].strip():
        if not check_tool_installed(exec_cmd[0]):
            _pause_and_clear()
            return

    out_file = None
    if stdout_path:
        try:
            out_file = open(stdout_path, "wb")
        except (FileNotFoundError, PermissionError, OSError) as exc:
            print(f"{RED}[!] Çıktı dosyası açılamadı veya yazılamadı: {stdout_path} ({exc}){RESET}")
            _pause_and_clear()
            return

    tool_stem = _extract_tool_stem(exec_cmd)
    save_via_tee = is_save_output() and stdout_path is None
    auto_log_path: Path | None = None
    if save_via_tee:
        if interactive or tool_stem in _INTERACTIVE_TOOLS:
            print(f"{YELLOW}[Not] Etkileşimli araç (TTY) olduğu için çıktı dosyasına yönlendirilmedi.{RESET}")
            save_via_tee = False
        else:
            outputs_dir = get_outputs_dir()
            try:
                outputs_dir.mkdir(parents=True, exist_ok=True)
                fix_ownership(outputs_dir)
                timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
                auto_log_path = outputs_dir / f"{timestamp}_{tool_stem}.log"
            except (PermissionError, OSError) as exc:
                print(f"{RED}[!] Çıktı klasörü oluşturulamadı: {outputs_dir} ({exc}){RESET}")
                _pause_and_clear()
                return

    rc: int | None = None
    try:
        if save_via_tee and auto_log_path is not None:
            rc, timed_out, interrupted = _run_with_tee(exec_cmd, auto_log_path, timeout=timeout)
            if timed_out:
                print(f"\n{YELLOW}[!] Komut zaman aşımına uğradı ({timeout} sn) ve sonlandırıldı.{RESET}")
            elif interrupted:
                print(f"\n{YELLOW}[!] Komut kullanıcı tarafından durduruldu.{RESET}")
            elif rc is not None and rc != 0:
                print(f"\n{YELLOW}[!] Komut sıfır olmayan çıkış kodu ile sonlandı (exit code: {rc}).{RESET}")
            if auto_log_path.exists():
                print(f"{GREEN}[+] Çıktı kaydedildi: {auto_log_path}{RESET}")
        elif out_file is not None:
            result = subprocess.run(exec_cmd, shell=False, stdout=out_file, timeout=timeout)
            rc = result.returncode
            if result.returncode != 0:
                print(f"\n{YELLOW}[!] Komut sıfır olmayan çıkış kodu ile sonlandı (exit code: {result.returncode}).{RESET}")
        else:
            result = subprocess.run(exec_cmd, shell=False, timeout=timeout)
            rc = result.returncode
            if result.returncode != 0:
                print(f"\n{YELLOW}[!] Komut sıfır olmayan çıkış kodu ile sonlandı (exit code: {result.returncode}).{RESET}")
    except subprocess.TimeoutExpired:
        print(f"\n{YELLOW}[!] Komut zaman aşımına uğradı ({timeout} sn) ve sonlandırıldı.{RESET}")
    except PermissionError as exc:
        target = exc.filename or (exec_cmd[0] if isinstance(exec_cmd, list) and exec_cmd else "dosya/komut")
        print(f"{RED}[!] İzin hatası: {target} çalıştırılamadı veya dosyaya yazılamadı.{RESET}")
    except FileNotFoundError as exc:
        tool_name = exc.filename or (exec_cmd[0] if isinstance(exec_cmd, list) and exec_cmd else "araç")
        print(
            f"{RED}[!] Araç veya dosya sistemde bulunamadı: {tool_name}. "
            f"Lütfen kurulu olduğundan ve PATH içinde yer aldığından emin olun.{RESET}"
        )
    except OSError as exc:
        print(f"{RED}[!] Komut çalıştırılırken sistem hatası oluştu: {exc}{RESET}")
    except KeyboardInterrupt:
        print(f"\n{YELLOW}[!] Komut kullanıcı tarafından durduruldu.{RESET}")
    except Exception as exc:
        print(f"{RED}[!] Komut çalıştırılırken beklenmeyen hata oluştu: {exc}{RESET}")
    finally:
        if out_file is not None:
            try:
                out_file.close()
            except OSError:
                pass
            if stdout_path:
                fix_ownership(Path(stdout_path))
        log_command(log_display_cmd, rc)

    if post_note:
        print(f"\n{CYAN}{BOLD}[NOT] {post_note}{RESET}")

    _pause_and_clear()
