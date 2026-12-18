"""
HASH ANALYZER Modülü - Hash türü tespiti (hash-identifier, hashid) ve John the Ripper ile kırma.
"""

import os

from Tools.common import (
    RED,
    RESET,
    YELLOW,
    ask_non_empty,
    ask_optional,
    print_module_header,
    run_command,
    wordlist_ref,
)

OPTIONS = [
    ("1", "hash-identifier       : Etkileşimli olarak hash algoritmasını tahmin eder"),
    ("2", "hashid                : Verilen hash değerinin olası algoritmalarını listeler"),
    ("3", "john --format=<tip>   : Belirtilen format ve rockyou.txt ile hash dosyası kırar"),
]


def run() -> None:
    """Hash Analyzer menüsünü çalıştırır."""
    print_module_header(
        category_title="HASH ANALYZER (Hash Tespiti & Kırma)",
        description="Bilinmeyen hash türlerini tespit eder ve John the Ripper ile wordlist saldırısı uygular.",
        options=OPTIONS,
    )

    while True:
        choice = input("Seçim (ID): ").strip()
        if choice == "0":
            return

        if choice == "1":
            run_command(
                ["hash-identifier"],
                param_notes="hash-identifier etkileşimli açılır; tespit etmek istediğiniz hash'i yapıştırın.",
            )
            return

        if choice == "2":
            hash_val = ask_non_empty("Analiz edilecek hash: ")
            run_command(
                ["hashid", hash_val],
                param_notes="hashid <hash>: Hash uzunluğu ve karakter yapısına göre olası türleri (MD5, SHA256 vb.) listeler.",
            )
            return

        if choice == "3":
            hash_type = ask_non_empty("Hash formatı (--format, örn: Raw-MD5, Raw-SHA256, bcrypt): ")
            hash_file = ask_non_empty("Hash dosyası yolu: ")
            default_rel = "Wordlist/rockyou.txt"
            custom_wl = ask_optional(f"Wordlist yolu (varsayılan: {default_rel}): ")

            if not custom_wl:
                gz_path = f"{default_rel}.gz"
                txt_exists = os.path.exists(default_rel)
                gz_exists = os.path.exists(gz_path)

                if not txt_exists and gz_exists:
                    print(
                        f"\n{YELLOW}[!] Sıkıştırılmış wordlist bulundu ({gz_path}) ancak açılmış hali yok. "
                        f"Kullanmadan önce açın: gunzip {gz_path}{RESET}"
                    )
                    continue

                wl_input = wordlist_ref("rockyou.txt")
                if wl_input is None:
                    continue

                if gz_exists and os.path.getsize(gz_path) > 0:
                    print(f"\n{YELLOW}[Not] {gz_path} dosyası da mevcut; açılmış {wl_input} kullanılıyor.{RESET}")
            else:
                wl_input = custom_wl
                if wl_input.endswith(".gz"):
                    unpacked_path = wl_input[:-3]
                    if not os.path.exists(wl_input):
                        print(f"{RED}[!] Wordlist bulunamadı: {wl_input}{RESET}")
                        continue
                    if os.path.getsize(wl_input) == 0:
                        print(f"{RED}[!] Wordlist boş (0 byte): {wl_input}{RESET}")
                        continue
                    if os.path.exists(unpacked_path) and os.path.getsize(unpacked_path) > 0:
                        print(
                            f"\n{YELLOW}[Not] {wl_input} sıkıştırılmış; açılmış sürüm mevcut: {unpacked_path}. "
                            f"Açmak için: gunzip {wl_input}{RESET}"
                        )
                    else:
                        print(
                            f"\n{YELLOW}[!] Seçilen wordlist sıkıştırılmış (.gz). "
                            f"Kullanmadan önce açın: gunzip {wl_input}{RESET}"
                        )
                    continue

                gz_path = f"{wl_input}.gz"
                if not os.path.exists(wl_input):
                    if os.path.exists(gz_path) and os.path.getsize(gz_path) > 0:
                        print(
                            f"\n{YELLOW}[!] Sıkıştırılmış wordlist bulundu ({gz_path}) ancak açılmış hali yok. "
                            f"Kullanmadan önce açın: gunzip {gz_path}{RESET}"
                        )
                    else:
                        print(f"{RED}[!] Wordlist bulunamadı: {wl_input}{RESET}")
                    continue

                if os.path.getsize(wl_input) == 0:
                    print(f"{RED}[!] Wordlist boş (0 byte): {wl_input}{RESET}")
                    continue

            cmd = ["john", f"--format={hash_type}", f"--wordlist={wl_input}", hash_file]
            run_command(
                cmd,
                param_notes=f"--format={hash_type}: Hash algoritması | --wordlist={wl_input}: Parola listesi | {hash_file}: Hedef dosya.",
            )
            return

        print(f"{RED}[!] Geçersiz ID{RESET}")
