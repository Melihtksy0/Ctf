"""
WHOIS Modülü - Domain ve IP sahiplik/kayıt bilgilerini sorgular.
"""

from Tools.common import (
    RED,
    RESET,
    ask_non_empty,
    print_module_header,
    run_command,
)

OPTIONS = [
    ("1", "whois <domain> : Alan adı kayıt, registrar ve nameserver bilgilerini sorgular"),
    ("2", "whois <IP>     : IP bloğu sahibi, ASN ve organizasyon bilgilerini sorgular"),
]


def run() -> None:
    """WHOIS menüsünü çalıştırır."""
    print_module_header(
        category_title="WHOIS (Kayıt & Sahiplik Bilgisi)",
        description="Bir domain veya IP adresinin kime/hangi kuruma ait olduğunu ve kayıt detaylarını gösterir.",
        options=OPTIONS,
    )

    while True:
        choice = input("Seçim (ID): ").strip()
        if choice == "0":
            return
        if choice == "1":
            domain = ask_non_empty("Domain (örn: example.com): ")
            run_command(
                ["whois", domain],
                param_notes="whois <domain>: Alan adı kayıt bilgilerini WHOIS sunucusundan çeker.",
            )
            return
        if choice == "2":
            ip_addr = ask_non_empty("IP Adresi: ")
            run_command(
                ["whois", ip_addr],
                param_notes="whois <IP>: IP adresinin bağlı olduğu ağ bloğu ve organizasyon bilgisini gösterir.",
            )
            return

        print(f"{RED}[!] Geçersiz ID{RESET}")
