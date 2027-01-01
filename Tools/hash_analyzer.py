"""
HASH ANALYZER Modülü - Hash türü tespiti (hash-identifier, hashid) ve John the Ripper ile kırma.
"""

from Tools.common import (
    RED,
    RESET,
    WORDLIST_DIR,
    ask_file_path,
    ask_non_empty,
    ask_optional,
    clear_output_area,
    print_module_header,
    resolve_wordlist_path,
    run_command,
    wordlist_ref,
)

OPTIONS = [
    ("1", "hash-identifier       : Etkileşimli olarak hash algoritmasını tahmin eder"),
    ("2", "hashid                : Verilen hash değerinin olası algoritmalarını listeler"),
    ("3", "john --format=<tip>   : Belirtilen format ve wordlist ile hash dosyası kırar"),
    ("4", "john --show           : Daha önce kırılmış (john.pot) parolaları gösterir"),
]


def run() -> None:
    """Hash Analyzer menüsünü çalıştırır."""
    while True:
        clear_output_area()
        print_module_header(
            category_title="HASH ANALYZER (Hash Tespiti & Kırma)",
            description="Bilinmeyen hash türlerini tespit eder ve John the Ripper ile wordlist saldırısı uygular.",
            options=OPTIONS,
        )

        while True:
            choice = input("Seçim (ID): ").strip().lower()
            if choice in ("0", "q"):
                return

            if choice == "1":
                run_command(
                    ["hash-identifier"],
                    param_notes="hash-identifier etkileşimli açılır; tespit etmek istediğiniz hash'i yapıştırın.",
                )
                break

            if choice == "2":
                hash_val = ask_non_empty("Analiz edilecek hash: ")
                run_command(
                    ["hashid", hash_val],
                    param_notes="hashid <hash>: Hash uzunluğu ve karakter yapısına göre olası türleri (MD5, SHA256 vb.) listeler.",
                )
                break

            if choice == "3":
                hash_type = ask_optional(
                    "Hash formatı (--format, örn: Raw-MD5, Raw-SHA256, bcrypt - otomatik için boş bırakın): "
                )
                hash_file = ask_file_path("Hash dosyası yolu: ")
                default_wl = WORDLIST_DIR / "rockyou.txt"
                custom_wl = ask_optional(f"Wordlist yolu (varsayılan: {default_wl}): ")

                wl_input = resolve_wordlist_path(custom_wl) if custom_wl else wordlist_ref("rockyou.txt")
                if wl_input is None:
                    continue

                cmd = ["john"]
                if hash_type:
                    cmd.append(f"--format={hash_type}")
                cmd.extend([f"--wordlist={wl_input}", hash_file])

                fmt_note = f"--format={hash_type}: Hash algoritması | " if hash_type else "Otomatik format tespiti | "
                run_command(
                    cmd,
                    param_notes=f"{fmt_note}--wordlist={wl_input}: Parola listesi | {hash_file}: Hedef dosya.",
                )
                break

            if choice == "4":
                hash_file = ask_file_path("Hash dosyası yolu: ")
                hash_type = ask_optional("Hash formatı (opsiyonel, örn: Raw-MD5): ")
                cmd = ["john", "--show"]
                if hash_type:
                    cmd.append(f"--format={hash_type}")
                cmd.append(hash_file)
                fmt_note = f"--format={hash_type}: Hash algoritması | " if hash_type else ""
                run_command(
                    cmd,
                    param_notes=f"{fmt_note}--show: John'un daha önce kırıp john.pot içine kaydettiği parolaları listeler.",
                )
                break

            print(f"{RED}[!] Geçersiz ID{RESET}")
