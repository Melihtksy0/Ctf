"""
STEGHIDE Modülü - Görsel/ses dosyalarından gizli veri çıkarma, bilgi alma ve veri gizleme.
"""

from Tools.common import (
    BOLD,
    GREEN,
    PURPLE,
    RED,
    RESET,
    ask_file_path,
    ask_optional,
    clear_output_area,
    print_module_header,
    run_command,
    wordlist_ref,
)

OPTIONS = [
    ("1", "extract : Dosyadan gizli veriyi çıkarır (şifre ile veya rockyou.txt brute-force)"),
    ("2", "info    : Dosya içinde gömülü veri olup olmadığını ve formatını kontrol eder"),
    ("3", "embed   : Taşıyıcı dosya içine gizli dosya gömer (-cf taşıyıcı -ef gizlenecek)"),
]


def run() -> None:
    """Steghide menüsünü çalıştırır."""
    while True:
        clear_output_area()
        print_module_header(
            category_title="STEGHIDE (Steganografi)",
            description="JPEG, BMP, WAV ve AU dosyalarının içine gizlenmiş verileri analiz eder, çıkarır veya gömer.",
            options=OPTIONS,
        )

        while True:
            choice = input("Seçim (ID): ").strip().lower()
            if choice in ("0", "q"):
                return

            if choice == "1":
                stego_file = ask_file_path("Stego dosya yolu: ")
                print(f"\n{BOLD}{PURPLE}--- Çıkarma Yöntemi ---{RESET}")
                print(f"  {GREEN}1{RESET} - Bilinen şifre (veya boş şifre) ile çıkar (steghide extract)")
                print(f"  {GREEN}2{RESET} - Wordlist/rockyou.txt ile şifre dene (stegcracker)")
                print(f"  {RED}0{RESET} - Geri")

                ran = False
                while True:
                    sub = input("Yöntem (ID): ").strip().lower()
                    if sub in ("0", "q"):
                        break
                    if sub == "1":
                        passphrase = ask_optional("Parola (boş ise Enter'a basın): ")
                        cmd = ["steghide", "extract", "-sf", stego_file, "-p", passphrase]
                        run_command(
                            cmd,
                            param_notes="-sf: Stego dosya | -p: Parola (boş bırakılırsa parolasız dener).",
                        )
                        ran = True
                        break
                    if sub == "2":
                        wl = wordlist_ref("rockyou.txt")
                        if wl is None:
                            continue
                        cmd = ["stegcracker", stego_file, wl]
                        run_command(
                            cmd,
                            param_notes=f"stegcracker <dosya> {wl}: Steghide parolasını wordlist ile kırar.",
                        )
                        ran = True
                        break
                    print(f"{RED}[!] Geçersiz ID{RESET}")

                break

            if choice == "2":
                stego_file = ask_file_path("Dosya yolu: ")
                run_command(
                    ["steghide", "info", stego_file],
                    param_notes="info <dosya>: Dosyadaki gömülü veri boyutunu, şifreleme bilgisini ve dosya adını gösterir.",
                )
                break

            if choice == "3":
                cover_file = ask_file_path("Taşıyıcı dosya yolu (-cf): ")
                embed_file = ask_file_path("Gizlenecek dosya yolu (-ef): ")
                run_command(
                    ["steghide", "embed", "-cf", cover_file, "-ef", embed_file],
                    param_notes=(
                        "-cf: Cover file (taşıyıcı) | -ef: Embed file (gizlenecek dosya). "
                        "Steghide parolayı etkileşimli olarak soracaktır."
                    ),
                )
                break

            print(f"{RED}[!] Geçersiz ID{RESET}")
