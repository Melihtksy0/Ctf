"""
COMMIX Modülü - Otomatik OS Command Injection tespit ve sömürü aracı.
"""

from Tools.common import (
    RED,
    RESET,
    ask_non_empty,
    clear_output_area,
    print_module_header,
    run_command,
)

OPTIONS = [
    ("1", "--url=<url>                    : GET parametreleri üzerinden Command Injection test eder"),
    ("2", "--url=<url> --data=<post_data> : POST gövdesindeki parametreler üzerinden test eder"),
]


def run() -> None:
    """Commix menüsünü çalıştırır."""
    while True:
        clear_output_area()
        print_module_header(
            category_title="COMMIX (Command Injection)",
            description="Web uygulamalarındaki işletim sistemi komut enjeksiyonu (OS Command Injection) açıklarını tespit eder.",
            options=OPTIONS,
            warning="Sadece CTF/lab ortamında, izinli hedeflerde kullanın.",
        )

        while True:
            choice = input("Seçim (ID): ").strip().lower()
            if choice in ("0", "q"):
                return

            if choice == "1":
                url = ask_non_empty("Hedef URL (örn: http://target/ping.php?ip=127.0.0.1): ")
                run_command(
                    ["commix", f"--url={url}"],
                    param_notes="--url=<url>: GET parametrelerini OS komut enjeksiyonuna karşı tarar.",
                )
                break

            if choice == "2":
                url = ask_non_empty("Hedef URL: ")
                post_data = ask_non_empty("POST verisi (örn: ip=127.0.0.1&submit=Go): ")
                run_command(
                    ["commix", f"--url={url}", f"--data={post_data}"],
                    param_notes="--url: Hedef URL | --data: POST isteği gövdesinde test edilecek parametreler.",
                )
                break

            print(f"{RED}[!] Geçersiz ID{RESET}")
