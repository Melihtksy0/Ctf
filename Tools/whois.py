"""
WHOIS Modülü - Domain ve IP sahiplik/kayıt bilgilerini sorgular.
"""

from Tools.common import (
    RED,
    RESET,
    ask_target,
    clear_output_area,
    print_module_header,
    run_command,
)

OPTIONS = [
    ("1", "whois <domain> : Alan adı kayıt, registrar ve nameserver bilgilerini sorgular"),
    ("2", "whois <IP>     : IP bloğu sahibi, ASN ve organizasyon bilgilerini sorgular"),
]


def run() -> None:
    """WHOIS menüsünü çalıştırır."""
    while True:
        clear_output_area()
        print_module_header(
            category_title="WHOIS (Kayıt & Sahiplik Bilgisi)",
            description="Bir domain veya IP adresinin kime/hangi kuruma ait olduğunu ve kayıt detaylarını gösterir.",
            options=OPTIONS,
            tool_bin="whois",
        )

        while True:
            choice = input("Seçim (ID): ").strip().lower()
            if choice in ("0", "q"):
                return
            if choice == "1":
                domain = ask_target("Domain (örn: example.com): ")
                run_command(
                    ["whois", domain],
                    param_notes="whois <domain>: Alan adı kayıt bilgilerini WHOIS sunucusundan çeker.",
                    timeout=30,
                )
                break
            if choice == "2":
                ip_addr = ask_target("IP Adresi: ", kind="ip")
                run_command(
                    ["whois", ip_addr],
                    param_notes="whois <IP>: IP adresinin bağlı olduğu ağ bloğu ve organizasyon bilgisini gösterir.",
                    timeout=30,
                )
                break

            print(f"{RED}[!] Geçersiz ID{RESET}")
