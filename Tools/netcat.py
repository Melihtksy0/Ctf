"""
NETCAT Modülü - TCP/UDP dinleyici, bağlantı kurma, reverse shell ve dosya alma.
"""

import os

from Tools.common import (
    RED,
    RESET,
    YELLOW,
    ask_non_empty,
    ask_optional,
    ask_port,
    clear_output_area,
    print_module_header,
    run_command,
)

OPTIONS = [
    ("1", "Dinleyici (nc -lvnp <port>)            : Belirtilen portta gelen bağlantıları dinler (sadece PORT)"),
    ("2", "Bağlantı kur (nc <IP> <port>)          : Hedef IP ve porta TCP bağlantısı kurar"),
    ("3", "Reverse shell dinleyici (nc -lvnp <p>) : Reverse shell bağlantısı yakalamak için port dinler"),
    ("4", "Dosya al dinleyici (nc -lvnp <p> > f)  : Gelen veriyi doğrudan belirtilen dosyaya kaydeder"),
]


def run() -> None:
    """Netcat menüsünü çalıştırır."""
    while True:
        clear_output_area()
        print_module_header(
            category_title="NETCAT (Ağ İsviçre Çakısı)",
            description="Port dinleme, hedef porta bağlanma, reverse shell yakalama ve ağ üzerinden dosya aktarımı sağlar.",
            options=OPTIONS,
        )

        while True:
            choice = input("Seçim (ID): ").strip().lower()
            if choice in ("0", "q"):
                return

            if choice in ("1", "3"):
                port = ask_port("Dinlenecek PORT: ")
                role_note = (
                    "Reverse shell yakalamak için dinleyici başlatılır."
                    if choice == "3"
                    else "Genel amaçlı TCP port dinleyicisi başlatılır."
                )
                run_command(
                    ["nc", "-lvnp", port],
                    param_notes=f"-l: Listen (dinle) | -v: Verbose | -n: DNS çözümleme yok | -p: Port.\n{role_note}",
                )
                break

            if choice == "2":
                ip_addr = ask_non_empty("Hedef IP: ")
                port = ask_port("Hedef PORT: ")
                run_command(
                    ["nc", ip_addr, port],
                    param_notes="nc <IP> <port>: Hedef IP ve porta doğrudan TCP bağlantısı açar (banner grabbing / etkileşim).",
                )
                break

            if choice == "4":
                port = ask_port("Dinlenecek PORT: ")
                out_file = ask_non_empty("Kaydedilecek dosya adı: ")
                if os.path.exists(out_file):
                    confirm = ask_optional(
                        f"{YELLOW}[!] '{out_file}' zaten mevcut. Üzerine yazılsın mı? (e/H): {RESET}"
                    ).lower()
                    if confirm not in ("e", "evet", "y", "yes"):
                        print(f"{YELLOW}[!] İşlem iptal edildi.{RESET}")
                        continue
                run_command(
                    ["nc", "-lvnp", port],
                    param_notes="-lvnp <port> > <dosya>: Porta gelen tüm veriyi terminale basmak yerine dosyaya yazar.",
                    stdout_path=out_file,
                )
                break

            print(f"{RED}[!] Geçersiz ID{RESET}")
