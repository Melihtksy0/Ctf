"""
GOBUSTER Modülü - İki seviyeli menü ile dizin, DNS subdomain ve vhost keşfi.
"""

from Tools.common import (
    BOLD,
    GREEN,
    PURPLE,
    RED,
    RESET,
    YELLOW,
    ask_non_empty,
    ask_optional,
    clear_output_area,
    print_module_header,
    run_command,
    wordlist_ref,
)

MODE_OPTIONS = [
    ("1", "dir   : Web sunucusunda gizli dizin ve dosya taraması"),
    ("2", "dns   : Hedef domain altında subdomain (alt alan adı) taraması"),
    ("3", "vhost : Aynı IP üzerindeki sanal host (Virtual Host) taraması"),
]

DIR_WORDLISTS = [
    ("1", "common.txt"),
    ("2", "DirBuster-2007_directory-list-2.3-small.txt"),
    ("3", "DirBuster-2007_directory-list-2.3-medium.txt"),
    ("4", "DirBuster-2007_directory-list-2.3-big.txt"),
    ("5", "raft-large-directories.txt"),
    ("6", "raft-large-files.txt"),
]

SUBDOMAIN_WORDLISTS = [
    ("1", "subdomains-top1million-5000.txt"),
    ("2", "subdomains-top1million-20000.txt"),
]


def _normalize_url(url: str) -> str:
    """URL http:// veya https:// ile başlamıyorsa Türkçe uyarır ve http:// önekini sorar."""
    cleaned = url.strip()
    if not cleaned.lower().startswith(("http://", "https://")):
        print(f"{YELLOW}[!] URL 'http://' veya 'https://' ile başlamıyor: {cleaned}{RESET}")
        add_prefix = ask_optional("Başına 'http://' eklensin mi? (E/h): ").lower()
        if add_prefix in ("", "e", "evet", "y", "yes"):
            cleaned = f"http://{cleaned}"
            print(f"{YELLOW}[!] Güncellenmiş URL: {cleaned}{RESET}")
    return cleaned


def _select_wordlist(wl_options: list[tuple[str, str]], title: str) -> str | None:
    """Wordlist alt menüsünü gösterir ve seçilen dosya yolunu döndürür."""
    print(f"\n{BOLD}{PURPLE}--- {title} ---{RESET}")
    for wid, wname in wl_options:
        print(f"  {GREEN}{wid}{RESET} - Wordlist/{wname}")
    print(f"  {RED}0{RESET} - Geri")

    wl_map = dict(wl_options)
    while True:
        wchoice = input("Wordlist Seçimi (ID): ").strip().lower()
        if wchoice in ("0", "q"):
            return None
        if wchoice in wl_map:
            wl = wordlist_ref(wl_map[wchoice])
            if wl is not None:
                return wl
            continue
        print(f"{RED}[!] Geçersiz ID{RESET}")


def run() -> None:
    """Gobuster iki seviyeli menüsünü çalıştırır."""
    while True:
        clear_output_area()
        print_module_header(
            category_title="GOBUSTER (Dizin / Subdomain / VHost Keşfi)",
            description="Wordlist kullanarak web dizinlerini, gizli dosyaları, subdomainleri ve virtual host'ları brute-force ile bulur.",
            options=MODE_OPTIONS,
        )

        while True:
            mode = input("Mod Seçimi (ID): ").strip().lower()
            if mode in ("0", "q"):
                return

            if mode == "1":
                wl = _select_wordlist(DIR_WORDLISTS, "Dizin/Dosya Wordlist Seçimi")
                if wl is None:
                    break
                url = _normalize_url(ask_non_empty("Hedef URL (örn: http://10.10.10.10): "))
                ext_raw = ask_optional("Opsiyonel dosya uzantıları (-x, örn: php,txt,html - boş bırakılabilir): ")
                ext = ",".join(part.strip().lstrip(".") for part in ext_raw.split(",") if part.strip().lstrip("."))
                cmd = ["gobuster", "dir", "-u", url, "-w", wl]
                notes = "dir: Dizin/dosya modu | -u: Hedef URL | -w: Wordlist dosyası."
                if ext:
                    cmd.extend(["-x", ext])
                    notes += f" | -x {ext}: Aranacak dosya uzantıları."
                run_command(cmd, param_notes=notes)
                break

            if mode == "2":
                wl = _select_wordlist(SUBDOMAIN_WORDLISTS, "Subdomain Wordlist Seçimi")
                if wl is None:
                    break
                domain = ask_non_empty("Hedef Domain (örn: example.com): ")
                cmd = ["gobuster", "dns", "-d", domain, "-w", wl]
                run_command(
                    cmd,
                    param_notes="dns: Subdomain keşif modu | -d: Hedef domain | -w: Subdomain wordlist'i.",
                )
                break

            if mode == "3":
                wl = _select_wordlist(SUBDOMAIN_WORDLISTS, "VHost Wordlist Seçimi")
                if wl is None:
                    break
                url = _normalize_url(ask_non_empty("Hedef URL (örn: http://example.com): "))
                cmd = ["gobuster", "vhost", "-u", url, "-w", wl, "--append-domain"]
                run_command(
                    cmd,
                    param_notes=(
                        "vhost: Host header üzerinden sanal sunucu keşfi | -u: Hedef URL | "
                        "-w: Wordlist | --append-domain: Kelimelerin sonuna ana domaini ekler."
                    ),
                )
                break

            print(f"{RED}[!] Geçersiz ID{RESET}")
