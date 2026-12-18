"""
NETCAT Modülü - TCP/UDP dinleyici, bağlantı kurma, reverse shell ve dosya alma.
"""

import shlex

from Tools.common import (
    RED,
    RESET,
    ask_non_empty,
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
    print_module_header(
        category_title="NETCAT (Ağ İsviçre Çakısı)",
        description="Port dinleme, hedef porta bağlanma, reverse shell yakalama ve ağ üzerinden dosya aktarımı sağlar.",
        options=OPTIONS,
    )

    while True:
        choice = input("Seçim (ID): ").strip()
        if choice == "0":
            return

        if choice in ("1", "3"):
            port = ask_non_empty("Dinlenecek PORT: ")
            role_note = (
                "Reverse shell yakalamak için dinleyici başlatılır."
                if choice == "3"
                else "Genel amaçlı TCP port dinleyicisi başlatılır."
            )
            run_command(
                ["nc", "-lvnp", port],
                param_notes=f"-l: Listen (dinle) | -v: Verbose | -n: DNS çözümleme yok | -p: Port.\n{role_note}",
            )
            return

        if choice == "2":
            ip_addr = ask_non_empty("Hedef IP: ")
            port = ask_non_empty("Hedef PORT: ")
            run_command(
                ["nc", ip_addr, port],
                param_notes="nc <IP> <port>: Hedef IP ve porta doğrudan TCP bağlantısı açar (banner grabbing / etkileşim).",
            )
            return

        if choice == "4":
            port = ask_non_empty("Dinlenecek PORT: ")
            out_file = ask_non_empty("Kaydedilecek dosya adı: ")
            cmd = f"nc -lvnp {shlex.quote(port)} > {shlex.quote(out_file)}"
            run_command(
                cmd,
                param_notes="-lvnp <port> > <dosya>: Porta gelen tüm veriyi terminale basmak yerine dosyaya yazar.",
                shell=True,
            )
            return

        print(f"{RED}[!] Geçersiz ID{RESET}")
