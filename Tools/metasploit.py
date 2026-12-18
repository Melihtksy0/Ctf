"""
METASPLOIT Modülü - Metasploit Framework konsolunu (msfconsole) başlatır.
"""

from Tools.common import (
    RED,
    RESET,
    print_module_header,
    run_command,
)

OPTIONS = [
    ("1", "msfconsole başlat : Etkileşimli Metasploit Framework konsolunu açar"),
]


def run() -> None:
    """Metasploit menüsünü çalıştırır."""
    print_module_header(
        category_title="METASPLOIT FRAMEWORK",
        description="Zafiyet tarama, exploit ve post-exploitation işlemleri için msfconsole'u başlatır.",
        options=OPTIONS,
        warning="Sadece CTF/lab ortamında, izinli hedeflerde kullanın.",
    )

    while True:
        choice = input("Seçim (ID): ").strip()
        if choice == "0":
            return
        if choice == "1":
            run_command(
                ["msfconsole"],
                param_notes="msfconsole açıldıktan sonra 'search', 'use', 'set RHOSTS', 'run' komutlarını kendiniz girebilirsiniz.",
            )
            return
        print(f"{RED}[!] Geçersiz ID{RESET}")
