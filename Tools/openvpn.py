"""
OPENVPN Modülü - CTF platformlarına (TryHackMe, HackTheBox vb.) .ovpn ile bağlanır.
"""

from Tools.common import (
    RED,
    RESET,
    ask_non_empty,
    print_module_header,
    run_command,
)

OPTIONS = [
    ("1", "--config <dosya.ovpn> : Belirtilen OpenVPN yapılandırma dosyasıyla VPN bağlantısı kurar"),
]


def run() -> None:
    """OpenVPN menüsünü çalıştırır."""
    print_module_header(
        category_title="OPENVPN (CTF VPN Bağlantısı)",
        description="TryHackMe, HackTheBox gibi CTF ağlarına .ovpn profil dosyası üzerinden tünel açar.",
        options=OPTIONS,
    )

    while True:
        choice = input("Seçim (ID): ").strip()
        if choice == "0":
            return

        if choice == "1":
            ovpn_file = ask_non_empty("OpenVPN dosya yolu (.ovpn): ")
            run_command(
                ["openvpn", "--config", ovpn_file],
                param_notes="--config <dosya.ovpn>: VPN sunucu adresi, sertifika ve anahtar bilgilerini içeren profili yükler.",
            )
            return

        print(f"{RED}[!] Geçersiz ID{RESET}")
