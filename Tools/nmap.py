"""
NMAP Modülü - Ağ keşfi, port tarama ve servis/işletim sistemi tespiti.
"""

from Tools.common import (
    RED,
    RESET,
    YELLOW,
    ask_non_empty,
    ask_optional,
    clear_output_area,
    is_root,
    print_module_header,
    run_command,
)

OPTIONS = [
    ("1", "-sn                   : Ping taraması (port taramadan canlı host keşfi)"),
    ("2", "-p 1-65535 -sV -sS -T4: Tüm 65535 portu SYN ile tara ve servis versiyonlarını bul (root)"),
    ("3", "-v -sS -A -T4         : Ayrıntılı agresif tarama (OS, versiyon, script, traceroute) (root)"),
    ("4", "-v -sS -A -T5         : Çok hızlı (-T5) ayrıntılı agresif tarama (root)"),
    ("5", "-v -sV -O -sS -T5     : Servis versiyonu (-sV) + İşletim sistemi (-O) tespiti (root)"),
    ("6", "-Pn -sS -sV           : Host'u canlı varsay (ping atlama) + SYN & versiyon taraması (root)"),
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
    while True:
        clear_output_area()
        warning = (
            "Root yetkisi algılanmadı. -sS ve -O taramaları için 'sudo python3 CTF.py' önerilir."
            if not is_root()
            else None
        )
        print_module_header(
            category_title="NMAP (Ağ & Port Tarama)",
            description="Hedef sistemdeki açık portları, çalışan servisleri ve işletim sistemini tespit eder.",
            options=OPTIONS,
            warning=warning,
        )

        while True:
            choice = input("Seçim (ID): ").strip().lower()
            if choice in ("0", "q"):
                return
            if choice not in PROFILES:
                print(f"{RED}[!] Geçersiz ID{RESET}")
                continue

            target = ask_non_empty("Hedef (IP veya domain): ")
            base_flags, notes = PROFILES[choice]
            flags = list(base_flags)

            needs_root = "-sS" in flags or "-O" in flags
            if needs_root and not is_root():
                print(
                    f"{YELLOW}[!] Bu profil root yetkisi gerektiriyor (-sS / -O). "
                    f"Root olmadan -sT (TCP connect) ile devam edilebilir.{RESET}"
                )
                fallback = ask_optional("Root olmadan -sT ile çalıştırılsın mı? (E/h): ").lower()
                if fallback in ("", "e", "evet", "y", "yes"):
                    flags = ["-sT" if f == "-sS" else f for f in flags if f != "-O"]
                    notes += " | (Root olmadığı için -sS -> -sT dönüştürüldü, -O çıkarıldı.)"

            cmd = ["nmap", *flags, target]
            run_command(cmd, param_notes=notes)
            break
