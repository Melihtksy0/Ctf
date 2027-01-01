"""
DIG/DNS Modülü - DNS kayıtlarını ve zone transfer (AXFR) durumunu sorgular.
"""

from Tools.common import (
    BOLD,
    GREEN,
    PURPLE,
    RED,
    RESET,
    ask_non_empty,
    ask_target,
    clear_output_area,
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
    ("7", "Standart kayıtlar : A, AAAA, CNAME veya SOA kaydını sorgular"),
]

STANDARD_RECORDS = {
    "1": "A",
    "2": "AAAA",
    "3": "CNAME",
    "4": "SOA",
}


def run() -> None:
    """DIG/DNS menüsünü çalıştırır."""
    while True:
        clear_output_area()
        print_module_header(
            category_title="DIG / DNS (Alan Adı Sistemi Sorguları)",
            description="Domainlere ait A, AAAA, CNAME, SOA, MX, NS, TXT kayıtlarını, ters DNS ve zone transfer açıklarını sorgular.",
            options=OPTIONS,
            tool_bin="dig",
        )

        while True:
            choice = input("Seçim (ID): ").strip().lower()
            if choice in ("0", "q"):
                return

            if choice in ("1", "2", "3", "4"):
                record_map = {"1": "ANY", "2": "MX", "3": "NS", "4": "TXT"}
                rtype = record_map[choice]
                domain = ask_target("Domain: ")
                run_command(
                    ["dig", domain, rtype],
                    param_notes=f"dig <domain> {rtype}: Belirtilen domain için {rtype} DNS kaydını sorgular.",
                    timeout=20,
                )
                break

            if choice == "5":
                ip_addr = ask_target("IP Adresi: ", kind="ip")
                run_command(
                    ["dig", "-x", ip_addr],
                    param_notes="-x <IP>: IP adresinden domain adına ters DNS (PTR) çözümlemesi yapar.",
                    timeout=20,
                )
                break

            if choice == "6":
                domain = ask_target("Domain: ")
                nameserver = ask_non_empty("Nameserver (örn: ns1.example.com veya IP): ")
                run_command(
                    ["dig", "axfr", f"@{nameserver}", domain],
                    param_notes="axfr @<ns> <domain>: Hedef DNS sunucusunda Zone Transfer açığı olup olmadığını test eder.",
                    timeout=20,
                )
                break

            if choice == "7":
                print(f"\n{BOLD}{PURPLE}--- Standart DNS Kayıt Tipi ---{RESET}")
                for rid, rname in STANDARD_RECORDS.items():
                    print(f"  {GREEN}{rid}{RESET} - {rname}")
                print(f"  {RED}0{RESET} - Geri")

                selected_type = None
                while True:
                    sub = input("Kayıt Tipi (ID): ").strip().lower()
                    if sub in ("0", "q"):
                        break
                    if sub in STANDARD_RECORDS:
                        selected_type = STANDARD_RECORDS[sub]
                        break
                    print(f"{RED}[!] Geçersiz ID{RESET}")

                if selected_type is None:
                    break

                domain = ask_target("Domain: ")
                run_command(
                    ["dig", domain, selected_type],
                    param_notes=f"dig <domain> {selected_type}: Belirtilen domain için {selected_type} DNS kaydını sorgular.",
                    timeout=20,
                )
                break

            print(f"{RED}[!] Geçersiz ID{RESET}")
