"""
NMAP Modülü - Ağ keşfi, port tarama ve servis/işletim sistemi tespiti.
"""

from Tools.common import (
    RED,
    RESET,
    ask_non_empty,
    clear_output_area,
    print_module_header,
    run_command,
)

OPTIONS = [
    ("1", "-sn                   : Ping taraması (port taramadan canlı host keşfi)"),
    ("2", "-p 1-65535 -sV -sS -T4: Tüm 65535 portu SYN ile tara ve servis versiyonlarını bul"),
    ("3", "-v -sS -A -T4         : Ayrıntılı agresif tarama (OS, versiyon, script, traceroute)"),
    ("4", "-v -sS -A -T5         : Çok hızlı (-T5) ayrıntılı agresif tarama"),
    ("5", "-v -sV -O -sS -T5     : Servis versiyonu (-sV) + İşletim sistemi (-O) tespiti"),
    ("6", "-Pn -sS -sV           : Host'u canlı varsay (ping atlama) + SYN & versiyon taraması"),
    ("7", "-sC -sV -T4           : Varsayılan NSE scriptleri (-sC) + servis versiyonu (-sV)"),
]

PROFILES = {
    "1": (
        ["-sn"],
        "-sn: Host discovery (ICMP/ARP/TCP ping) yapar, port taraması yapmaz.",
    ),
    "2": (
        ["-p", "1-65535", "-sV", "-sS", "-T4"],
        "-p 1-65535: Tüm TCP portları | -sV: Servis versiyonları | -sS: Yarı-açık SYN tarama | -T4: Hızlı zamanlama.",
    ),
    "3": (
        ["-v", "-sS", "-A", "-T4"],
        "-v: Ayrıntılı çıktı | -sS: SYN tarama | -A: Agresif (OS + versiyon + default scripts + traceroute) | -T4: Hızlı.",
    ),
    "4": (
        ["-v", "-sS", "-A", "-T5"],
        "-v: Ayrıntılı | -sS: SYN | -A: Agresif tarama | -T5: En yüksek hız (paket kaybı riski artabilir).",
    ),
    "5": (
        ["-v", "-sV", "-O", "-sS", "-T5"],
        "-v: Ayrıntılı | -sV: Servis versiyonu | -O: İşletim sistemi tespiti | -sS: SYN | -T5: En yüksek hız.",
    ),
    "6": (
        ["-Pn", "-sS", "-sV"],
        "-Pn: Ping/keşif aşamasını atlar (ICMP engelli hedeflerde kullanılır) | -sS: SYN | -sV: Versiyon.",
    ),
    "7": (
        ["-sC", "-sV", "-T4"],
        "-sC: Varsayılan güvenli NSE scriptlerini çalıştırır | -sV: Servis versiyonu | -T4: Hızlı zamanlama.",
    ),
}


def run() -> None:
    """Nmap tarama menüsünü çalıştırır."""
    print_module_header(
        category_title="NMAP (Ağ & Port Tarama)",
        description="Hedef sistemdeki açık portları, çalışan servisleri ve işletim sistemini tespit eder.",
        options=OPTIONS,
    )

    while True:
        choice = input("Seçim (ID): ").strip()
        if choice == "0":
            return
        if choice not in PROFILES:
            print(f"{RED}[!] Geçersiz ID{RESET}")
            continue

        target = ask_non_empty("Hedef (IP veya domain): ")
        flags, notes = PROFILES[choice]
        cmd = ["nmap", *flags, target]
        run_command(cmd, param_notes=notes)
        clear_output_area()
        return
