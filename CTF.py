"""
CTF Çözücü - İnteraktif CTF Yardımcı ve Öğretim Aracı
Amaç: Otomasyon ile öğretmeyi birleştirmek; doğru komutu doğru parametrelerle
hatırlatıp subprocess üzerinden gerçekten çalıştırır.
"""

import sys

from Tools.common import (
    BOLD,
    CYAN,
    GREEN,
    PURPLE,
    RED,
    RESET,
    YELLOW,
    clear_output_area,
    enable_ansi,
    save_cursor,
)
from Tools import (
    commix,
    dig,
    exiftool,
    gobuster,
    hash_analyzer,
    hydra,
    medusa,
    metasploit,
    msfvenom,
    netcat,
    nmap,
    openvpn,
    ping_traceroute,
    sqlmap,
    steghide,
    weevely,
    whois,
)

# Mor renkli (ANSI purple) sabit ASCII banner (yalnızca ana menüde gösterilir; pyfiglet 'slant')
BANNER = (
    f"{PURPLE}{BOLD}\n"
    + r"""    __  ___________    ______  __   __________  __ _______ ______  __
   /  |/  / ____/ /   /  _/ / / /  /_  __/ __ \/ //_/ ___// __ \ \/ /
  / /|_/ / __/ / /    / // /_/ /    / / / / / / ,<  \__ \/ / / /\  /
 / /  / / /___/ /____/ // __  /    / / / /_/ / /| |___/ / /_/ / / /
/_/  /_/_____/_____/___/_/ /_/    /_/  \____/_/ |_/____/\____/ /_/
            [ CTF Yardımcı & Öğretim Aracı - Kali Linux ]"""
    + f"\n{RESET}"
)

# Menü ID -> Modül eşlemesi
TOOL_MODULES = {
    "1": nmap,
    "2": whois,
    "3": dig,
    "4": netcat,
    "5": ping_traceroute,
    "6": gobuster,
    "10": medusa,
    "11": hydra,
    "12": metasploit,
    "13": msfvenom,
    "20": hash_analyzer,
    "21": exiftool,
    "22": steghide,
    "30": sqlmap,
    "31": commix,
    "32": weevely,
    "40": openvpn,
}


def print_main_menu() -> None:
    """Ana menü kategorilerini ve araç ID'lerini ekrana basar."""
    print(BANNER)
    print(f"{BOLD}{CYAN}TOOLS:{RESET}")
    print(f"  {GREEN}1{RESET}-NMAP    {GREEN}2{RESET}-WHOIS    {GREEN}3{RESET}-DIG/DNS    {GREEN}4{RESET}-NETCAT    {GREEN}5{RESET}-PING/TRACEROUTE    {GREEN}6{RESET}-GOBUSTER")
    print(f"\n{BOLD}{CYAN}BRUTE FORCE:{RESET}")
    print(f"  {GREEN}10{RESET}-MEDUSA    {GREEN}11{RESET}-HYDRA    {GREEN}12{RESET}-METASPLOIT    {GREEN}13{RESET}-MSFVENOM")
    print(f"\n{BOLD}{CYAN}CRYPTOLOGY & STEG:{RESET}")
    print(f"  {GREEN}20{RESET}-HASH ANALYZER    {GREEN}21{RESET}-EXIFTOOL    {GREEN}22{RESET}-STEGHIDE")
    print(f"\n{BOLD}{CYAN}INJECTION:{RESET}")
    print(f"  {GREEN}30{RESET}-SQLMAP    {GREEN}31{RESET}-COMMIX    {GREEN}32{RESET}-WEEVELY")
    print(f"\n{BOLD}{CYAN}VPN:{RESET}")
    print(f"  {GREEN}40{RESET}-OPENVPN")
    print(f"\n  {RED}0 / q{RESET} - Çıkış")
    print("=" * 72)
    save_cursor()


def main() -> None:
    """Ana menü döngüsü."""
    enable_ansi()
    print_main_menu()

    while True:
        try:
            choice = input(f"\n{BOLD}{PURPLE}CTF > {RESET}").strip().lower()
        except (KeyboardInterrupt, EOFError):
            print(f"\n{YELLOW}Çıkış yapılıyor...{RESET}")
            sys.exit(0)

        if choice in ("0", "q"):
            print(f"{YELLOW}Çıkış yapılıyor...{RESET}")
            break

        module = TOOL_MODULES.get(choice)
        if module is None:
            print(f"{RED}[!] Geçersiz ID{RESET}")
            continue

        # Seçilen araç modülünü çalıştır; modülden çıkınca sadece alt alanı temizle
        clear_output_area()
        module.run()
        clear_output_area()


if __name__ == "__main__":
    main()
