"""
PING / TRACEROUTE Modülü - Erişilebilirlik ve ağ yolu (hop) analizi.
"""

import os

from Tools.common import (
    RED,
    RESET,
    YELLOW,
    ask_target,
    clear_output_area,
    is_root,
    print_module_header,
    run_command,
)

OPTIONS = [
    ("1", "ping (4 paket)        : Hedefe 4 adet ICMP Echo paketi gönderir"),
    ("2", "ping (1 paket)        : Hedefe tek ICMP paketi gönderir (hızlı canlılık testi)"),
    ("3", "traceroute <hedef>    : Hedefe giden ağ rotasını (hop'ları) izler"),
    ("4", "traceroute -I <hedef> : Hedefe giden ağ rotasını ICMP Echo paketleriyle izler (Linux)"),
]


def run() -> None:
    """Ping/Traceroute menüsünü çalıştırır."""
    count_flag = "-n" if os.name == "nt" else "-c"

    while True:
        clear_output_area()
        print_module_header(
            category_title="PING / TRACEROUTE (Erişilebilirlik & Rota Analizi)",
            description="Hedefin ayakta olup olmadığını (TTL/gecikme) ve paketlerin hangi yönlendiricilerden geçtiğini gösterir.",
            options=OPTIONS,
            tool_bin="ping",
        )

        while True:
            choice = input("Seçim (ID): ").strip().lower()
            if choice in ("0", "q"):
                return

            if choice in ("1", "2", "3", "4"):
                target = ask_target("Hedef (IP veya domain): ")
                if choice == "1":
                    run_command(
                        ["ping", count_flag, "4", target],
                        param_notes=f"{count_flag} 4: Gönderilecek ping paketi sayısını 4 ile sınırlar.",
                        timeout=30,
                    )
                elif choice == "2":
                    run_command(
                        ["ping", count_flag, "1", target],
                        param_notes=f"{count_flag} 1: Yalnızca 1 ping paketi göndererek hızlı erişim kontrolü yapar.",
                        timeout=30,
                    )
                elif choice == "3":
                    trace_cmd = ["tracert", target] if os.name == "nt" else ["traceroute", target]
                    run_command(
                        trace_cmd,
                        param_notes=f"{trace_cmd[0]}: Paketin hedefe ulaşana kadar geçtiği tüm ağ düğümlerini listeler.",
                        timeout=60,
                    )
                elif choice == "4":
                    if os.name == "nt":
                        run_command(
                            ["tracert", target],
                            param_notes="Windows'ta tracert varsayılan olarak ICMP Echo kullanır.",
                            timeout=60,
                        )
                    else:
                        if not is_root():
                            print(
                                f"{YELLOW}[!] Uyarı: 'traceroute -I' (ICMP) ham soket gerektirdiği için "
                                f"Linux'ta genellikle root/sudo yetkisi ister (ör. sudo python3 CTF.py).{RESET}"
                            )
                        run_command(
                            ["traceroute", "-I", target],
                            param_notes="-I: Varsayılan UDP yerine ICMP ECHO paketleri kullanarak traceroute yapar (firewall aşmada yararlı).",
                            timeout=60,
                        )
                break

            print(f"{RED}[!] Geçersiz ID{RESET}")
