"""
EXIFTOOL Modülü - Dosya/görsel metadata inceleme, GPS okuma ve temizleme.
"""

from Tools.common import (
    RED,
    RESET,
    ask_non_empty,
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
    print_module_header(
        category_title="EXIFTOOL (Metadata Analizi & Temizleme)",
        description="Görsel, PDF veya medya dosyalarındaki gizli yorumları, yazar bilgisini ve GPS koordinatlarını okur/siler.",
        options=OPTIONS,
    )

    while True:
        choice = input("Seçim (ID): ").strip()
        if choice == "0":
            return

        if choice in ("1", "2", "3"):
            file_path = ask_non_empty("Dosya yolu: ")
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
                run_command(
                    ["exiftool", "-all=", file_path],
                    param_notes="-all=: Dosyadaki tüm metadata alanlarını temizler (orijinali _original olarak yedekler).",
                )
            return

        print(f"{RED}[!] Geçersiz ID{RESET}")
