"""
METASPLOIT Modülü - Metasploit Framework konsolunu (msfconsole) başlatır.
"""

from Tools.common import (
    RED,
    RESET,
    clear_output_area,
    print_module_header,
    run_command,
)

OPTIONS = [
    ("1", "msfconsole başlat    : Etkileşimli Metasploit Framework konsolunu açar"),
    ("2", "msfconsole -q başlat : Banner olmadan hızlı şekilde konsolu açar"),
]


def run() -> None:
    """Metasploit menüsünü çalıştırır."""
    while True:
        clear_output_area()
        print_module_header(
            category_title="METASPLOIT FRAMEWORK",
            description="Zafiyet tarama, exploit ve post-exploitation işlemleri için msfconsole'u başlatır.",
            options=OPTIONS,
            warning="Sadece CTF/lab ortamında, izinli hedeflerde kullanın.",
        )

        while True:
            choice = input("Seçim (ID): ").strip().lower()
            if choice in ("0", "q"):
                return
            if choice == "1":
                run_command(
                    ["msfconsole"],
                    param_notes="msfconsole açıldıktan sonra 'search', 'use', 'set RHOSTS', 'run' komutlarını kendiniz girebilirsiniz.",
                )
                break
            if choice == "2":
                run_command(
                    ["msfconsole", "-q"],
                    param_notes="-q (quiet): Başlangıç banner'ını atlayarak konsolu daha hızlı açar.",
                )
                break
            print(f"{RED}[!] Geçersiz ID{RESET}")
