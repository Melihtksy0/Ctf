"""
Ortak yardımcı fonksiyonlar, ANSI renk sabitleri ve modül şablonu yardımcıları.
Tüm Tools/*.py modülleri bu dosyadaki ortak işlevleri kullanır.
"""

import os
import shlex
import subprocess
import sys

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
    """İmleç konumunu kaydeder (menü/banner alanını sabit tutmak için)."""
    sys.stdout.write("\033[s")
    sys.stdout.flush()


def clear_output_area() -> None:
    """
    Sadece kaydedilen menü/banner altındaki önceki komut çıktısını temizler.
    Tam ekran clear yapmaz; üstteki banner/menü alanı sabit kalır.
    """
    sys.stdout.write("\033[u\033[J")
    sys.stdout.flush()


def wordlist_ref(filename: str) -> str | None:
    """
    Wordlist klasöründeki dosyaya göreli yol döndürür.
    Dosya yoksa veya 0 byte ise [!] hata mesajı basıp None döner.
    """
    rel_path = f"Wordlist/{filename}"
    if not os.path.exists(rel_path):
        print(f"{RED}[!] Wordlist bulunamadı: {rel_path}{RESET}")
        return None
    if os.path.getsize(rel_path) == 0:
        print(f"{RED}[!] Wordlist boş (0 byte): {rel_path}{RESET}")
        return None
    return rel_path


PASS_WORDLISTS = [
    ("1", "fasttrack.txt"),
    ("2", "top-passwords-shortlist.txt"),
    ("3", "500-worst-passwords.txt"),
    ("4", "10k-most-common.txt"),
    ("5", "rockyou.txt"),
]


def ask_user_option(single_flag: str, list_flag: str) -> tuple[str, str] | None:
    """Tek kullanıcı adı veya kullanıcı listesi seçimi yapar (0 ile iptal)."""
    print(f"\n{BOLD}{PURPLE}--- Kullanıcı Adı / Liste Seçimi ---{RESET}")
    print(f"  {GREEN}1{RESET} - Tek kullanıcı adı gir ({single_flag})")
    print(f"  {GREEN}2{RESET} - Wordlist/top-usernames-shortlist.txt ({list_flag})")
    print(f"  {RED}0{RESET} - Geri")

    while True:
        choice = input("Seçim (ID): ").strip()
        if choice == "0":
            return None
        if choice == "1":
            username = ask_non_empty("Kullanıcı adı: ")
            return single_flag, username
        if choice == "2":
            wl = wordlist_ref("top-usernames-shortlist.txt")
            if wl is None:
                return None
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
        choice = input("Şifre Listesi (ID): ").strip()
        if choice == "0":
            return None
        if choice in pass_map:
            wl = wordlist_ref(pass_map[choice])
            if wl is None:
                return None
            return wl
        print(f"{RED}[!] Geçersiz ID{RESET}")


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


def ask_optional(prompt_text: str) -> str:
    """Opsiyonel girdi istemi (boş bırakılabilir)."""
    return input(prompt_text).strip()


def print_module_header(
    category_title: str,
    description: str,
    options: list[tuple[str, str]],
    warning: str | None = None,
) -> None:
    """
    Her Tools/*.py modülü için ortak şablonu ekrana basar:
    [varsa ⚠ risk uyarısı] -> [kısa açıklama] -> [kategori başlığı] ->
    [ID listesi + parametre açıklamaları] -> [0-Geri]
    """
    print()
    if warning:
        print(f"{YELLOW}{BOLD}⚠ UYARI: {warning}{RESET}")
    print(f"{CYAN}{description}{RESET}")
    print(f"{BOLD}{PURPLE}=== {category_title} ==={RESET}")
    for opt_id, opt_desc in options:
        print(f"  {GREEN}{opt_id}{RESET} - {opt_desc}")
    print(f"  {RED}0{RESET} - Geri (Ana Menü)")
    print("-" * 60)


def run_command(
    cmd: list[str] | str,
    param_notes: str | None = None,
    shell: bool = False,
    post_note: str | None = None,
) -> None:
    """
    Verilen komutu ve parametre açıklamasını gösterir, subprocess ile çalıştırır
    ve çıktı sonrası sadece çıktı alanını temizler.
    """
    if param_notes:
        print(f"\n{YELLOW}[Parametre Açıklaması]{RESET}\n{param_notes}")

    if isinstance(cmd, list):
        display_cmd = " ".join(shlex.quote(part) for part in cmd)
    else:
        display_cmd = cmd

    print(f"\n{GREEN}[+] Çalıştırılan Komut:{RESET} {BOLD}{display_cmd}{RESET}\n")

    try:
        subprocess.run(cmd, shell=shell)
    except FileNotFoundError as exc:
        tool_name = exc.filename or (cmd[0] if isinstance(cmd, list) and cmd else "araç")
        print(
            f"{RED}[!] Araç sistemde bulunamadı: {tool_name}. "
            f"Lütfen kurulu olduğundan ve PATH içinde yer aldığından emin olun.{RESET}"
        )
    except KeyboardInterrupt:
        print(f"\n{YELLOW}[!] Komut kullanıcı tarafından durduruldu.{RESET}")
    except Exception as exc:
        print(f"{RED}[!] Komut çalıştırılırken hata oluştu: {exc}{RESET}")

    if post_note:
        print(f"\n{CYAN}{BOLD}[NOT] {post_note}{RESET}")

    input(f"\n{DIM}[Ana menüye/alt menüye dönmek veya devam etmek için Enter'a basın...]{RESET}")
    clear_output_area()
