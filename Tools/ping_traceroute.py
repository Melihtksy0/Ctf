"""
PING / TRACEROUTE Modülü - Erişilebilirlik ve ağ yolu (hop) analizi.
"""

from Tools.common import (
    RED,
    RESET,
    ask_non_empty,
    print_module_header,
    run_command,
)

OPTIONS = [
    ("1", "ping -c 4 <hedef>     : Hedefe 4 adet ICMP Echo paketi gönderir"),
    ("2", "ping -c 1 <hedef>     : Hedefe tek ICMP paketi gönderir (hızlı canlılık testi)"),
    ("3", "traceroute <hedef>    : Hedefe giden ağ rotasını (hop'ları) UDP ile izler"),
    ("4", "traceroute -I <hedef> : Hedefe giden ağ rotasını ICMP Echo paketleriyle izler"),
]


def run() -> None:
    """Ping/Traceroute menüsünü çalıştırır."""
    print_module_header(
        category_title="PING / TRACEROUTE (Erişilebilirlik & Rota Analizi)",
        description="Hedefin ayakta olup olmadığını (TTL/gecikme) ve paketlerin hangi yönlendiricilerden geçtiğini gösterir.",
        options=OPTIONS,
    )

    while True:
        choice = input("Seçim (ID): ").strip()
        if choice == "0":
            return

        if choice in ("1", "2", "3", "4"):
            target = ask_non_empty("Hedef (IP veya domain): ")
            if choice == "1":
                run_command(
                    ["ping", "-c", "4", target],
                    param_notes="-c 4: Gönderilecek ping paketi sayısını 4 ile sınırlar (Linux/Kali sözdizimi).",
                )
            elif choice == "2":
                run_command(
                    ["ping", "-c", "1", target],
                    param_notes="-c 1: Yalnızca 1 ping paketi göndererek hızlı erişim kontrolü yapar.",
                )
            elif choice == "3":
                run_command(
                    ["traceroute", target],
                    param_notes="traceroute: Paketin hedefe ulaşana kadar geçtiği tüm ağ düğümlerini listeler.",
                )
            elif choice == "4":
                run_command(
                    ["traceroute", "-I", target],
                    param_notes="-I: Varsayılan UDP yerine ICMP ECHO paketleri kullanarak traceroute yapar (firewall aşmada yararlı).",
                )
            return

        print(f"{RED}[!] Geçersiz ID{RESET}")
