"""
SQLMAP Modülü - SQL Injection tespiti ve adım adım veritabanı dump işlemi.
Her adım bağımsızdır ve birbirinden ayrı çalıştırılır.
"""

from Tools.common import (
    RED,
    RESET,
    ask_non_empty,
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
    print_module_header(
        category_title="SQLMAP (Otomatik SQL Injection)",
        description="Web parametrelerindeki SQL enjeksiyonu açıklarını test eder ve veritabanı verilerini adım adım çeker.",
        options=OPTIONS,
        warning="Sadece CTF/lab ortamında, izinli hedeflerde kullanın.",
    )

    while True:
        choice = input("Adım Seçimi (ID): ").strip()
        if choice == "0":
            return

        if choice == "1":
            url = ask_non_empty("Hedef URL (örn: http://target/item.php?id=1): ")
            run_command(
                ["sqlmap", "-u", url, "--dbs"],
                param_notes="-u: Hedef URL | --dbs: Erişilebilir tüm veritabanı adlarını listeler.",
            )
            return

        if choice == "2":
            url = ask_non_empty("Hedef URL: ")
            db_name = ask_non_empty("Veritabanı adı (-D): ")
            run_command(
                ["sqlmap", "-u", url, "-D", db_name, "--tables"],
                param_notes=f"-D {db_name}: Hedef veritabanı | --tables: Bu veritabanındaki tabloları listeler.",
            )
            return

        if choice == "3":
            url = ask_non_empty("Hedef URL: ")
            db_name = ask_non_empty("Veritabanı adı (-D): ")
            table_name = ask_non_empty("Tablo adı (-T): ")
            run_command(
                ["sqlmap", "-u", url, "-D", db_name, "-T", table_name, "--dump"],
                param_notes=f"-D {db_name} -T {table_name}: Hedef tablo | --dump: Tablodaki satırları ekrana/CSV'ye döker.",
            )
            return

        if choice == "4":
            req_file = ask_non_empty("HTTP Request dosyası yolu (-r): ")
            run_command(
                ["sqlmap", "-r", req_file, "--batch", "--dbs"],
                param_notes="-r: Burp/raw HTTP istek dosyası | --batch: Sorulara varsayılan yanıt ver | --dbs: Veritabanlarını listele.",
            )
            return

        print(f"{RED}[!] Geçersiz ID{RESET}")
