"""
HYDRA Modülü - Ağ servisleri ve HTTP POST formları için çevrimiçi parola kırma aracı.
"""

from Tools.common import (
    RED,
    RESET,
    ask_non_empty,
    ask_optional,
    ask_pass_wordlist,
    ask_user_option,
    print_module_header,
    run_command,
)

OPTIONS = [
    ("1", "SSH            : SSH servisine (port 22) brute-force"),
    ("2", "FTP            : FTP servisine (port 21) brute-force"),
    ("3", "HTTP POST FORM : Web giriş formuna (http-post-form) brute-force"),
    ("4", "SMB            : Windows/Samba SMB paylaşım servisine brute-force"),
    ("5", "MySQL          : MySQL veritabanı servisine (port 3306) brute-force"),
]


def run() -> None:
    """Hydra menüsünü çalıştırır."""
    print_module_header(
        category_title="HYDRA (Online Brute-Force)",
        description="SSH, FTP, SMB, MySQL ve Web Login formlarına paralel parola denemeleri yapar.",
        options=OPTIONS,
        warning="Sadece CTF/lab ortamında, izinli hedeflerde kullanın.",
    )

    service_map = {
        "1": "ssh",
        "2": "ftp",
        "4": "smb",
        "5": "mysql",
    }

    while True:
        choice = input("Servis Seçimi (ID): ").strip()
        if choice == "0":
            return

        if choice in service_map:
            service = service_map[choice]
            target = ask_non_empty("Hedef IP: ")
            user_opt = ask_user_option("-l", "-L")
            if user_opt is None:
                continue
            u_flag, u_val = user_opt
            p_list = ask_pass_wordlist()
            if p_list is None:
                continue

            cmd = ["hydra", u_flag, u_val, "-P", p_list, target, service]
            notes = (
                f"{u_flag}: Kullanıcı adı/listesi | -P: Şifre wordlist'i | "
                f"{target}: Hedef IP | {service}: Hedef servis modülü."
            )
            run_command(cmd, param_notes=notes)
            return

        if choice == "3":
            target = ask_non_empty("Hedef IP / Host: ")
            endpoint = ask_non_empty("Login endpoint path'i (örn: /login.php): ")
            user_field = ask_optional("Kullanıcı adı form alanı (varsayılan: username): ") or "username"
            pass_field = ask_optional("Şifre form alanı (varsayılan: password): ") or "password"
            fail_msg = ask_non_empty("Başarısız giriş mesajı (örn: Invalid credentials): ")
            user_opt = ask_user_option("-l", "-L")
            if user_opt is None:
                continue
            u_flag, u_val = user_opt
            p_list = ask_pass_wordlist()
            if p_list is None:
                continue

            form_spec = f"{endpoint}:{user_field}=^USER^&{pass_field}=^PASS^:{fail_msg}"
            cmd = ["hydra", u_flag, u_val, "-P", p_list, target, "http-post-form", form_spec]
            notes = (
                f"{u_flag}: Kullanıcı | -P: Şifre listesi | http-post-form: POST form modülü.\n"
                "^USER^ ve ^PASS^ yer tutucuları Hydra tarafından wordlist'ten doldurulur."
            )
            run_command(cmd, param_notes=notes)
            return

        print(f"{RED}[!] Geçersiz ID{RESET}")
