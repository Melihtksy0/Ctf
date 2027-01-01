#!/usr/bin/env python3
"""
CTF Çözücü - İnteraktif CTF Yardımcı ve Öğretim Aracı
Amaç: Otomasyon ile öğretmeyi birleştirmek; doğru komutu doğru parametrelerle
hatırlatıp subprocess üzerinden gerçekten çalıştırır.
"""

import argparse
from pathlib import Path
import sys

_ROOT_DIR = str(Path(__file__).resolve().parent)
if _ROOT_DIR not in sys.path:
    sys.path.insert(0, _ROOT_DIR)

from Tools.common import (
    BOLD,
    CONFIG_PATH,
    CYAN,
    DIM,
    GREEN,
    PURPLE,
    RED,
    RESET,
    YELLOW,
    apply_user_config,
    clear_output_area,
    enable_ansi,
    get_active_session,
    get_custom_wordlist_dir,
    is_dry_run,
    is_preview_mode,
    is_save_output,
    load_user_config,
    print_tool_status,
    read_history_lines,
    save_user_config,
    set_custom_wordlist_dir,
    set_dry_run,
    set_preview_mode,
    set_save_output,
)
from Tools import (
    codec,
    commix,
    dig,
    exiftool,
    forensics,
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
    reference,
    session_mgr,
    sqlmap,
    steghide,
    subnet_calc,
    web_inspect,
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
    "7": subnet_calc,
    "8": web_inspect,
    "10": medusa,
    "11": hydra,
    "12": metasploit,
    "13": msfvenom,
    "20": hash_analyzer,
    "21": exiftool,
    "22": steghide,
    "23": codec,
    "24": forensics,
    "30": sqlmap,
    "31": commix,
    "32": weevely,
    "40": openvpn,
    "50": reference,
    "51": session_mgr,
}


def _format_status_line() -> str:
    """Aktif oturum veya dry-run/önizleme/kayıt modları açıksa kısa durum satırı üretir."""
    parts: list[str] = []
    session = get_active_session()
    if session is not None:
        parts.append(f"Oturum: {session[0]}")
    if is_dry_run():
        parts.append("DRY-RUN: AÇIK")
    if is_preview_mode():
        parts.append("ÖNİZLEME: AÇIK")
    if is_save_output():
        parts.append("KAYIT: AÇIK")
    return " | ".join(parts)


def print_main_menu() -> None:
    """Ana menü kategorilerini ve araç ID'lerini ekrana basar."""
    clear_output_area()
    print(BANNER)
    status_line = _format_status_line()
    if status_line:
        print(f"  {YELLOW}{BOLD}[{status_line}]{RESET}\n")
    print(f"{BOLD}{CYAN}TOOLS:{RESET}")
    print(f"  {GREEN}1{RESET}-NMAP    {GREEN}2{RESET}-WHOIS    {GREEN}3{RESET}-DIG/DNS    {GREEN}4{RESET}-NETCAT")
    print(f"  {GREEN}5{RESET}-PING/TRACEROUTE    {GREEN}6{RESET}-GOBUSTER    {GREEN}7{RESET}-SUBNET CALC    {GREEN}8{RESET}-WEB/TLS")
    print(f"\n{BOLD}{CYAN}BRUTE FORCE:{RESET}")
    print(f"  {GREEN}10{RESET}-MEDUSA    {GREEN}11{RESET}-HYDRA    {GREEN}12{RESET}-METASPLOIT    {GREEN}13{RESET}-MSFVENOM")
    print(f"\n{BOLD}{CYAN}CRYPTOLOGY & STEG:{RESET}")
    print(f"  {GREEN}20{RESET}-HASH ANALYZER    {GREEN}21{RESET}-EXIFTOOL    {GREEN}22{RESET}-STEGHIDE")
    print(f"  {GREEN}23{RESET}-CODEC            {GREEN}24{RESET}-FORENSICS")
    print(f"\n{BOLD}{CYAN}INJECTION:{RESET}")
    print(f"  {GREEN}30{RESET}-SQLMAP    {GREEN}31{RESET}-COMMIX    {GREEN}32{RESET}-WEEVELY")
    print(f"\n{BOLD}{CYAN}VPN:{RESET}")
    print(f"  {GREEN}40{RESET}-OPENVPN")
    print(f"\n{BOLD}{CYAN}REHBER & OTURUM:{RESET}")
    print(f"  {GREEN}50{RESET}-REFERANS REHBER    {GREEN}51{RESET}-OTURUM & WRITE-UP")
    print(f"\n  {GREEN}97{RESET}-ÖNİZLEME / DRY-RUN MODU")
    print(f"  {GREEN}99{RESET}-ARAÇ KURULUM KONTROLÜ")
    print(f"\n  {RED}0 / q{RESET} - Çıkış")
    print("=" * 72)


def _run_mode_menu() -> None:
    """Dry-Run, Önizleme (Onay) ve Çıktı Kayıt modlarını açıp kapatan alt ekran."""
    while True:
        clear_output_area()
        dry_status = f"{GREEN}AÇIK{RESET}" if is_dry_run() else f"{RED}KAPALI{RESET}"
        prev_status = f"{GREEN}AÇIK{RESET}" if is_preview_mode() else f"{RED}KAPALI{RESET}"
        save_status = f"{GREEN}AÇIK{RESET}" if is_save_output() else f"{RED}KAPALI{RESET}"
        custom_dir = get_custom_wordlist_dir()
        custom_label = str(custom_dir) if custom_dir is not None else "ayarlı değil"
        print(f"\n{BOLD}{PURPLE}=== Önizleme / Dry-Run / Kayıt Modu ==={RESET}")
        print(f"{CYAN}Komutları çalıştırmadan görmek, onay almak veya ayarları yönetmek için seçin.{RESET}")
        print(f"  {GREEN}1{RESET} - Dry-Run Modu (komut çalıştırılmaz)      : [{dry_status}]")
        print(f"  {GREEN}2{RESET} - Önizleme / Onay Modu (çalıştırmadan sor): [{prev_status}]")
        print(f"  {GREEN}3{RESET} - Çıktıları Oturuma/Dosyaya Kaydet        : [{save_status}]")
        print(f"  {GREEN}4{RESET} - Ayarları Kalıcı Kaydet (config.json)")
        print(f"  {GREEN}5{RESET} - Özel Wordlist Klasörü Ayarla ({custom_label})")
        print(f"  {RED}0 / q{RESET} - Geri (Ana Menü)")
        print("-" * 60)
        try:
            sub = input(f"\n{BOLD}{PURPLE}Mod > {RESET}").strip().lower()
        except (KeyboardInterrupt, EOFError):
            return
        if sub in ("0", "q"):
            return
        if sub == "1":
            set_dry_run(not is_dry_run())
        elif sub == "2":
            set_preview_mode(not is_preview_mode())
        elif sub == "3":
            set_save_output(not is_save_output())
        elif sub == "4":
            if save_user_config():
                print(f"{GREEN}[+] Ayarlar kaydedildi: {CONFIG_PATH}{RESET}")
            else:
                print(f"{RED}[!] Ayarlar kaydedilemedi: {CONFIG_PATH}{RESET}")
            try:
                input(f"{DIM}[Devam etmek için Enter'a basın...]{RESET}")
            except (KeyboardInterrupt, EOFError):
                return
        elif sub == "5":
            try:
                raw_dir = input("Özel wordlist klasörü (boş Enter temizler): ").strip()
            except (KeyboardInterrupt, EOFError):
                return
            if not raw_dir:
                set_custom_wordlist_dir(None)
                print(f"{YELLOW}[+] Özel wordlist klasörü temizlendi.{RESET}")
            else:
                set_custom_wordlist_dir(raw_dir)
                chosen = get_custom_wordlist_dir()
                print(f"{GREEN}[+] Özel wordlist klasörü ayarlandı: {chosen}{RESET}")
            try:
                input(f"{DIM}[Devam etmek için Enter'a basın...]{RESET}")
            except (KeyboardInterrupt, EOFError):
                return
        else:
            print(f"{RED}[!] Geçersiz ID{RESET}")
            try:
                input(f"{DIM}[Devam etmek için Enter'a basın...]{RESET}")
            except (KeyboardInterrupt, EOFError):
                return


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Komut satırı argümanlarını ayrıştırır."""
    parser = argparse.ArgumentParser(description="CTF Yardımcı & Öğretim Aracı")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Harici araçların PATH kurulum durumunu yazdırıp çıkar.",
    )
    parser.add_argument(
        "--history",
        nargs="?",
        const=20,
        type=int,
        default=None,
        metavar="N",
        help="Son N komut geçmişi satırını yazdırıp çıkar (varsayılan: 20).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Dry-run modunu etkinleştirir (komutlar çalıştırılmaz).",
    )
    parser.add_argument(
        "--preview",
        action="store_true",
        help="Önizleme (çalıştırmadan önce onay) modunu etkinleştirir.",
    )
    parser.add_argument(
        "--save-output",
        action="store_true",
        help="Etkileşimli olmayan araç çıktılarını oturum veya outputs/ dizinine kaydeder.",
    )
    parser.add_argument(
        "--session",
        type=str,
        default=None,
        metavar="AD",
        help="Belirtilen adla CTF oturumu başlatır.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    """Ana menü döngüsü ve CLI giriş noktası."""
    args = parse_args(argv)
    enable_ansi()
    apply_user_config(load_user_config())

    if args.dry_run:
        set_dry_run(True)
    if args.preview:
        set_preview_mode(True)
    if args.save_output:
        set_save_output(True)
    if args.session is not None:
        try:
            session_mgr.start_session(args.session)
        except Exception as exc:
            print(f"{YELLOW}[!] Oturum başlatılamadı ({args.session}): {exc}{RESET}")

    if args.check:
        print_tool_status()
        return

    if args.history is not None:
        if args.history <= 0:
            print(f"{YELLOW}[!] Geçmiş satır sayısı 0'dan büyük bir sayı olmalıdır (girilen: {args.history}).{RESET}")
            return
        lines = read_history_lines(args.history)
        if not lines:
            print("Henüz komut geçmişi yok.")
        else:
            for line in lines:
                print(line)
        return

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

        if choice == "97":
            _run_mode_menu()
            print_main_menu()
            continue

        if choice == "99":
            clear_output_area()
            print_tool_status()
            try:
                input(f"\n{DIM}[Ana menüye dönmek için Enter'a basın...]{RESET}")
            except (KeyboardInterrupt, EOFError):
                pass
            print_main_menu()
            continue

        module = TOOL_MODULES.get(choice)
        if module is None:
            print(f"{RED}[!] Geçersiz ID{RESET}")
            continue

        # Seçilen araç modülünü çalıştır; iptal veya beklenmeyen hatada güvenli şekilde ana menüye dön
        try:
            module.run()
        except (KeyboardInterrupt, EOFError):
            print(f"\n{YELLOW}[!] İşlem iptal edildi, ana menüye dönülüyor...{RESET}")
        except Exception as exc:
            print(f"\n{RED}[!] Modül çalıştırılırken beklenmeyen bir hata oluştu: {exc}{RESET}")
            try:
                input(f"\n{DIM}[Ana menüye dönmek için Enter'a basın...]{RESET}")
            except (KeyboardInterrupt, EOFError):
                pass
        print_main_menu()


if __name__ == "__main__":
    main()
