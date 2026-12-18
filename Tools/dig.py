"""
DIG/DNS Modülü - DNS kayıtlarını ve zone transfer (AXFR) durumunu sorgular.
"""

from Tools.common import (
    RED,
    RESET,
    ask_non_empty,
    print_module_header,
    run_command,
)

OPTIONS = [
    ("1", "ANY               : Tüm erişilebilir DNS kayıtlarını sorgular"),
    ("2", "MX                : E-posta (Mail Exchange) sunucu kayıtlarını sorgular"),
    ("3", "NS                : Yetkili Name Server kayıtlarını sorgular"),
    ("4", "TXT               : SPF, DKIM, doğrulama veya gizli CTF notları içeren TXT kayıtları"),
    ("5", "-x <IP>           : Ters DNS (Reverse PTR) sorgusu yapar"),
    ("6", "AXFR @<ns>        : Zone Transfer (tüm zone dosyasını çekme) denemesi yapar"),
]


def run() -> None:
    """DIG/DNS menüsünü çalıştırır."""
    print_module_header(
        category_title="DIG / DNS (Alan Adı Sistemi Sorguları)",
        description="Domainlere ait A, MX, NS, TXT kayıtlarını, ters DNS ve zone transfer açıklarını sorgular.",
        options=OPTIONS,
    )

    while True:
        choice = input("Seçim (ID): ").strip()
        if choice == "0":
            return

        if choice in ("1", "2", "3", "4"):
            record_map = {"1": "ANY", "2": "MX", "3": "NS", "4": "TXT"}
            rtype = record_map[choice]
            domain = ask_non_empty("Domain: ")
            run_command(
                ["dig", domain, rtype],
                param_notes=f"dig <domain> {rtype}: Belirtilen domain için {rtype} DNS kaydını sorgular.",
            )
            return

        if choice == "5":
            ip_addr = ask_non_empty("IP Adresi: ")
            run_command(
                ["dig", "-x", ip_addr],
                param_notes="-x <IP>: IP adresinden domain adına ters DNS (PTR) çözümlemesi yapar.",
            )
            return

        if choice == "6":
            domain = ask_non_empty("Domain: ")
            nameserver = ask_non_empty("Nameserver (örn: ns1.example.com veya IP): ")
            run_command(
                ["dig", "axfr", f"@{nameserver}", domain],
                param_notes="axfr @<ns> <domain>: Hedef DNS sunucusunda Zone Transfer açığı olup olmadığını test eder.",
            )
            return

        print(f"{RED}[!] Geçersiz ID{RESET}")
