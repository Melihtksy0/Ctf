"""
EXIFTOOL Modülü - Dosya/görsel metadata inceleme, GPS okuma ve temizleme.
"""

from Tools.common import (
    RED,
    RESET,
    YELLOW,
    ask_file_path,
    ask_optional,
    clear_output_area,
    print_module_header,
    run_command,
)

OPTIONS = [
    ("1", "Tüm metadata       : Dosyadaki tüm EXIF/metadata alanlarını gösterir"),
    ("2", "Sadece GPS         : Yalnızca konum/GPS etiketlerini (-gps:all) gösterir"),
    ("3", "Metadata temizle   : Dosyadaki tüm metadata bilgilerini siler (-all=)"),
]


def run() -> None:
    """ExifTool menüsünü çalıştırır."""
    while True:
        clear_output_area()
        print_module_header(
            category_title="EXIFTOOL (Metadata Analizi & Temizleme)",
            description="Görsel, PDF veya medya dosyalarındaki gizli yorumları, yazar bilgisini ve GPS koordinatlarını okur/siler.",
            options=OPTIONS,
            tool_bin="exiftool",
        )

        while True:
            choice = input("Seçim (ID): ").strip().lower()
            if choice in ("0", "q"):
                return

            if choice in ("1", "2", "3"):
                file_path = ask_file_path("Dosya yolu: ")
                if choice == "1":
                    run_command(
                        ["exiftool", file_path],
                        param_notes="exiftool <dosya>: Dosyadaki tüm gömülü metadata etiketlerini listeler.",
                    )
                elif choice == "2":
                    run_command(
                        ["exiftool", "-gps:all", file_path],
                        param_notes="-gps:all: Yalnızca enlem, boylam ve rakım gibi GPS koordinat verilerini filtreler.",
                    )
                elif choice == "3":
                    confirm = ask_optional(
                        f"{YELLOW}[!] '{file_path}' dosyasının tüm metadata bilgisi silinecek (yedek: _original). Devam edilsin mi? (e/H): {RESET}"
                    ).lower()
                    if confirm not in ("e", "evet", "y", "yes"):
                        print(f"{YELLOW}[!] İşlem iptal edildi.{RESET}")
                        continue
                    run_command(
                        ["exiftool", "-all=", file_path],
                        param_notes="-all=: Dosyadaki tüm metadata alanlarını temizler (orijinali _original olarak yedekler).",
                    )
                break

            print(f"{RED}[!] Geçersiz ID{RESET}")
