"""
OPENVPN Modülü - CTF platformlarına (TryHackMe, HackTheBox vb.) .ovpn ile bağlanır.
"""

import os

from Tools.common import (
    CYAN,
    GREEN,
    RED,
    RESET,
    YELLOW,
    ask_file_path,
    ask_optional,
    clear_output_area,
    detect_local_ip,
    is_root,
    print_module_header,
    run_command,
)

OPTIONS = [
    ("1", "--config <dosya.ovpn> (ön plan)   : VPN bağlantısını ön planda kurar (Ctrl+C ile kapanır)"),
    ("2", "--config <dosya.ovpn> --daemon    : VPN bağlantısını arka planda başlatır (opsiyonel --log)"),
    ("3", "VPN / tun0 durum kontrolü         : Yerel/VPN IP adresini ve ağ arayüzlerini gösterir"),
]


def run() -> None:
    """OpenVPN menüsünü çalıştırır."""
    while True:
        clear_output_area()
        warning = (
            "OpenVPN (tun0 arayüzü) genellikle root yetkisi gerektirir: 'sudo python3 CTF.py' ile çalıştırın."
            if not is_root()
            else None
        )
        print_module_header(
            category_title="OPENVPN (CTF VPN Bağlantısı)",
            description="TryHackMe, HackTheBox gibi CTF ağlarına .ovpn profil dosyası üzerinden tünel açar.",
            options=OPTIONS,
            warning=warning,
            tool_bin="openvpn",
        )

        while True:
            choice = input("Seçim (ID): ").strip().lower()
            if choice in ("0", "q"):
                return

            if choice == "1":
                ovpn_file = ask_file_path("OpenVPN dosya yolu (.ovpn): ")
                run_command(
                    ["openvpn", "--config", ovpn_file],
                    param_notes=(
                        "--config <dosya.ovpn>: VPN sunucu adresi, sertifika ve anahtar bilgilerini içeren profili yükler.\n"
                        "Not: Ön plan modunda bu terminal açık kaldığı sürece VPN çalışır; Ctrl+C ile VPN bağlantısı kapanır."
                    ),
                    post_note="Ön plan oturumu sonlandı (Ctrl+C ile VPN bağlantısı kapatılır).",
                )
                break

            if choice == "2":
                ovpn_file = ask_file_path("OpenVPN dosya yolu (.ovpn): ")
                log_file = ask_optional("Log dosya yolu (opsiyonel, boş bırakılabilir): ")
                cmd = ["openvpn", "--config", ovpn_file, "--daemon"]
                param_notes = (
                    "--config <dosya.ovpn>: VPN sunucu adresi, sertifika ve anahtar bilgilerini içeren profili yükler.\n"
                    "--daemon: OpenVPN sürecini arka planda başlatır ve terminali serbest bırakır."
                )
                if log_file:
                    if len(log_file) >= 2 and log_file[0] == log_file[-1] and log_file[0] in ('"', "'"):
                        log_file = log_file[1:-1].strip()
                    log_file = os.path.expanduser(log_file)
                if log_file:
                    cmd.extend(["--log", log_file])
                    param_notes += "\n--log <dosya>: OpenVPN bağlantı günlüklerini belirtilen dosyaya yazar."
                post_note = (
                    "tun0 IP kontrolü için '3' seçeneğini veya 'ip -br a show tun0' komutunu kullanın. "
                    "Arka plandaki VPN'i durdurmak için: sudo pkill openvpn"
                )
                if log_file:
                    post_note += f" (Log: {log_file})"
                run_command(
                    cmd,
                    param_notes=param_notes,
                    post_note=post_note,
                    timeout=15,
                )
                break

            if choice == "3":
                local_ip = detect_local_ip()
                if local_ip:
                    print(f"\n{GREEN}[+] Tespit edilen yerel/VPN IP:{RESET} {CYAN}{local_ip}{RESET}")
                else:
                    print(f"\n{YELLOW}[!] Aktif yerel/VPN IP tespit edilemedi.{RESET}")
                status_cmd = ["ipconfig"] if os.name == "nt" else ["ip", "-br", "a"]
                status_note = (
                    "ipconfig: Windows ağ bağdaştırıcılarını ve IP adreslerini listeler."
                    if os.name == "nt"
                    else "ip -br a: Linux ağ arayüzlerini (tun0/tap0 dahil) özet ve IP bilgisiyle listeler."
                )
                run_command(
                    status_cmd,
                    param_notes=status_note,
                    timeout=10,
                )
                break

            print(f"{RED}[!] Geçersiz ID{RESET}")
