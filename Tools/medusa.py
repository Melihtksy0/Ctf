"""
MEDUSA Modülü - Hızlı, modüler ve paralel oturum açma (brute-force) aracı.
"""

from Tools.common import (
    RED,
    RESET,
    ask_non_empty,
    ask_pass_wordlist,
    ask_user_option,
    print_module_header,
    run_command,
)

OPTIONS = [
    ("1", "SSH : -M ssh (SSH servisine brute-force)"),
    ("2", "FTP : -M ftp (FTP servisine brute-force)"),
    ("3", "RDP : -M rdp (Uzak Masaüstü RDP servisine brute-force)"),
    ("4", "SMB : -M smbnt (SMB/Windows paylaşım servisine brute-force)"),
]


def run() -> None:
    """Medusa menüsünü çalıştırır."""
    print_module_header(
        category_title="MEDUSA (Paralel Servis Brute-Force)",
        description="Hydra'ya benzer şekilde ağ servislerine (-h hedef, -M modül) paralel parola saldırısı yapar.",
        options=OPTIONS,
        warning="Sadece CTF/lab ortamında, izinli hedeflerde kullanın. (Web form desteği yoktur)",
    )

    service_map = {
        "1": "ssh",
        "2": "ftp",
        "3": "rdp",
        "4": "smbnt",
    }

    while True:
        choice = input("Servis Seçimi (ID): ").strip()
        if choice == "0":
            return

        if choice in service_map:
            module_name = service_map[choice]
            target = ask_non_empty("Hedef IP: ")
            user_opt = ask_user_option("-u", "-U")
            if user_opt is None:
                continue
            u_flag, u_val = user_opt
            p_list = ask_pass_wordlist()
            if p_list is None:
                continue

            cmd = ["medusa", "-h", target, u_flag, u_val, "-P", p_list, "-M", module_name]
            notes = (
                f"-h: Hedef IP | {u_flag}: Kullanıcı adı/listesi | -P: Şifre listesi | "
                f"-M {module_name}: Kullanılacak Medusa servis modülü."
            )
            run_command(cmd, param_notes=notes)
            return

        print(f"{RED}[!] Geçersiz ID{RESET}")
