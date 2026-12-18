"""
GOBUSTER Modülü - İki seviyeli menü ile dizin, DNS subdomain ve vhost keşfi.
"""

from Tools.common import (
    BOLD,
    GREEN,
    PURPLE,
    RED,
    RESET,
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


def _select_wordlist(wl_options: list[tuple[str, str]], title: str) -> str | None:
    """Wordlist alt menüsünü gösterir ve seçilen dosya adını döndürür."""
    print(f"\n{BOLD}{PURPLE}--- {title} ---{RESET}")
    for wid, wname in wl_options:
        print(f"  {GREEN}{wid}{RESET} - Wordlist/{wname}")
    print(f"  {RED}0{RESET} - Geri")

    wl_map = dict(wl_options)
    while True:
        wchoice = input("Wordlist Seçimi (ID): ").strip()
        if wchoice == "0":
            clear_output_area()
            return None
        if wchoice in wl_map:
            return wordlist_ref(wl_map[wchoice])
        print(f"{RED}[!] Geçersiz ID{RESET}")


def run() -> None:
    """Gobuster iki seviyeli menüsünü çalıştırır."""
    print_module_header(
        category_title="GOBUSTER (Dizin / Subdomain / VHost Keşfi)",
        description="Wordlist kullanarak web dizinlerini, gizli dosyaları, subdomainleri ve virtual host'ları brute-force ile bulur.",
        options=MODE_OPTIONS,
    )

    while True:
        mode = input("Mod Seçimi (ID): ").strip()
        if mode == "0":
            return

        if mode == "1":
            wl = _select_wordlist(DIR_WORDLISTS, "Dizin/Dosya Wordlist Seçimi")
            if wl is None:
                continue
            url = ask_non_empty("Hedef URL (örn: http://10.10.10.10): ")
            ext = ask_optional("Opsiyonel dosya uzantıları (-x, örn: php,txt,html - boş bırakılabilir): ")
            cmd = ["gobuster", "dir", "-u", url, "-w", wl]
            notes = "dir: Dizin/dosya modu | -u: Hedef URL | -w: Wordlist dosyası."
            if ext:
                cmd.extend(["-x", ext])
                notes += f" | -x {ext}: Aranacak dosya uzantıları."
            run_command(cmd, param_notes=notes)
            return

        if mode == "2":
            wl = _select_wordlist(SUBDOMAIN_WORDLISTS, "Subdomain Wordlist Seçimi")
            if wl is None:
                continue
            domain = ask_non_empty("Hedef Domain (örn: example.com): ")
            cmd = ["gobuster", "dns", "-d", domain, "-w", wl]
            run_command(
                cmd,
                param_notes="dns: Subdomain keşif modu | -d: Hedef domain | -w: Subdomain wordlist'i.",
            )
            return

        if mode == "3":
            wl = _select_wordlist(SUBDOMAIN_WORDLISTS, "VHost Wordlist Seçimi")
            if wl is None:
                continue
            domain = ask_non_empty("Hedef Domain/URL (örn: http://example.com): ")
            cmd = ["gobuster", "vhost", "-u", domain, "-w", wl]
            run_command(
                cmd,
                param_notes="vhost: Host header üzerinden sanal sunucu keşfi | -u: Hedef | -w: Wordlist.",
            )
            return

        print(f"{RED}[!] Geçersiz ID{RESET}")
