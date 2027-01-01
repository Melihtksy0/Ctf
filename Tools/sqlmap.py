"""
SQLMAP Modülü - SQL Injection tespiti ve adım adım veritabanı dump işlemi.
Her adım bağımsızdır ve birbirinden ayrı çalıştırılır.
"""

from Tools.common import (
    RED,
    RESET,
    ask_file_path,
    ask_non_empty,
    clear_output_area,
    print_module_header,
    run_command,
)

OPTIONS = [
    ("1", "-u <url> --dbs                 : Hedef URL'deki veritabanı isimlerini listeler"),
    ("2", "-u <url> -D <db> --tables      : Seçilen veritabanındaki tabloları listeler"),
    ("3", "-u <url> -D <db> -T <t> --dump : Seçilen tablonun tüm içeriğini döker"),
    ("4", "-r <dosya> --batch --dbs       : Kaydedilmiş HTTP istek dosyası üzerinden --dbs tarar"),
]


def run() -> None:
    """SQLMap menüsünü çalıştırır (adımlar ayrı ve bağımsızdır)."""
    while True:
        clear_output_area()
        print_module_header(
            category_title="SQLMAP (Otomatik SQL Injection)",
            description="Web parametrelerindeki SQL enjeksiyonu açıklarını test eder ve veritabanı verilerini adım adım çeker.",
            options=OPTIONS,
            warning="Sadece CTF/lab ortamında, izinli hedeflerde kullanın.",
        )

        while True:
            choice = input("Adım Seçimi (ID): ").strip().lower()
            if choice in ("0", "q"):
                return

            if choice == "1":
                url = ask_non_empty("Hedef URL (örn: http://target/item.php?id=1): ")
                run_command(
                    ["sqlmap", "-u", url, "--dbs"],
                    param_notes="-u: Hedef URL | --dbs: Erişilebilir tüm veritabanı adlarını listeler.",
                )
                break

            if choice == "2":
                url = ask_non_empty("Hedef URL: ")
                db_name = ask_non_empty("Veritabanı adı (-D): ")
                run_command(
                    ["sqlmap", "-u", url, "-D", db_name, "--tables"],
                    param_notes=f"-u: Hedef URL | -D {db_name}: Hedef veritabanı | --tables: Bu veritabanındaki tabloları listeler.",
                )
                break

            if choice == "3":
                url = ask_non_empty("Hedef URL: ")
                db_name = ask_non_empty("Veritabanı adı (-D): ")
                table_name = ask_non_empty("Tablo adı (-T): ")
                run_command(
                    ["sqlmap", "-u", url, "-D", db_name, "-T", table_name, "--dump"],
                    param_notes=f"-u: Hedef URL | -D {db_name} -T {table_name}: Hedef tablo | --dump: Tablodaki satırları ekrana/CSV'ye döker.",
                )
                break

            if choice == "4":
                req_file = ask_file_path("HTTP Request dosyası yolu (-r): ")
                run_command(
                    ["sqlmap", "-r", req_file, "--batch", "--dbs"],
                    param_notes="-r: Burp/raw HTTP istek dosyası | --batch: Sorulara varsayılan yanıt ver | --dbs: Veritabanlarını listele.",
                )
                break

            print(f"{RED}[!] Geçersiz ID{RESET}")
