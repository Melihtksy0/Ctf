"""
SUBNET CALC Modülü - IPv4/IPv6 CIDR alt ağ hesaplayıcı ve IP üyelik kontrolü.
Yalnızca Python standart kütüphanesini (ipaddress) kullanır.
"""

from __future__ import annotations

import ipaddress

from Tools.common import (
    CYAN,
    DIM,
    GREEN,
    RED,
    RESET,
    YELLOW,
    ask_non_empty,
    clear_output_area,
    print_module_header,
)

OPTIONS = [
    ("1", "CIDR Alt Ağ Hesapla       : Ağ, broadcast, maske ve kullanılabilir host aralığı"),
    ("2", "IP Alt Ağa Ait mi?        : Verilen IP adresinin belirtilen CIDR içinde olup olmadığını kontrol eder"),
]


def calculate_subnet(cidr: str) -> dict[str, object]:
    """IPv4 veya IPv6 CIDR ifadesi için alt ağ bilgilerini hesaplar."""
    cleaned = cidr.strip()
    if not cleaned:
        raise ValueError("CIDR ifadesi boş olamaz.")

    try:
        network = ipaddress.ip_network(cleaned, strict=False)
    except ValueError as exc:
        raise ValueError(f"Geçersiz CIDR ifadesi: {cleaned}") from exc

    total = network.num_addresses
    prefixlen = network.prefixlen
    version = network.version

    if version == 4:
        broadcast: str | None = str(network.broadcast_address)
        if prefixlen == 32:
            usable_hosts = 1
            first_host = str(network.network_address)
            last_host = str(network.network_address)
        elif prefixlen == 31:
            # RFC 3021 noktadan noktaya bağlantılar: iki adres de kullanılabilir
            usable_hosts = 2
            first_host = str(network.network_address)
            last_host = str(network.broadcast_address)
        else:
            usable_hosts = total - 2
            first_host = str(network.network_address + 1)
            last_host = str(network.broadcast_address - 1)
    else:
        broadcast = None
        if prefixlen == 128:
            usable_hosts = 1
            first_host = str(network.network_address)
            last_host = str(network.network_address)
        elif prefixlen == 127:
            # RFC 6164 noktadan noktaya IPv6 bağlantıları
            usable_hosts = 2
            first_host = str(network.network_address)
            last_host = str(network.broadcast_address)
        else:
            usable_hosts = total
            first_host = str(network.network_address)
            last_host = str(network.broadcast_address)

    return {
        "network": str(network.network_address),
        "broadcast": broadcast,
        "netmask": str(network.netmask),
        "hostmask": str(network.hostmask),
        "prefixlen": prefixlen,
        "total_addresses": total,
        "usable_hosts": usable_hosts,
        "first_host": first_host,
        "last_host": last_host,
        "version": version,
    }


def is_ip_in_subnet(ip_str: str, cidr: str) -> bool:
    """Verilen IP adresinin belirtilen CIDR alt ağına ait olup olmadığını döndürür."""
    cleaned_ip = ip_str.strip()
    cleaned_cidr = cidr.strip()
    if not cleaned_ip:
        raise ValueError("IP adresi boş olamaz.")
    if not cleaned_cidr:
        raise ValueError("CIDR ifadesi boş olamaz.")

    try:
        ip_obj = ipaddress.ip_address(cleaned_ip)
    except ValueError as exc:
        raise ValueError(f"Geçersiz IP adresi: {cleaned_ip}") from exc

    try:
        network = ipaddress.ip_network(cleaned_cidr, strict=False)
    except ValueError as exc:
        raise ValueError(f"Geçersiz CIDR ifadesi: {cleaned_cidr}") from exc

    return ip_obj in network


def _pause() -> None:
    """Kullanıcıdan Enter bekler."""
    try:
        input(f"\n{DIM}[Devam etmek için Enter'a basın...]{RESET}")
    except (KeyboardInterrupt, EOFError):
        pass


def run() -> None:
    """Subnet Calculator menüsünü çalıştırır."""
    while True:
        clear_output_area()
        print_module_header(
            category_title="SUBNET CALCULATOR (IPv4/IPv6 CIDR)",
            description="CIDR bloklarını analiz eder; /31, /32 ve IPv6 /127, /128 kenar durumlarını doğru hesaplar.",
            options=OPTIONS,
        )

        while True:
            try:
                choice = input("Seçim (ID): ").strip().lower()
            except (KeyboardInterrupt, EOFError):
                return

            if choice in ("0", "q"):
                return

            if choice == "1":
                try:
                    cidr = ask_non_empty("CIDR girin (örn: 192.168.1.0/24 veya 2001:db8::/64): ")
                    info = calculate_subnet(cidr)
                    broadcast_text = info["broadcast"] if info["broadcast"] is not None else "Yok (IPv6)"
                    print(
                        f"\n{YELLOW}[Açıklama]{RESET} CIDR (/prefix), ağ bitlerinin sayısını belirler. "
                        "IPv4 /31 (RFC 3021) ve /32 ile IPv6 /127 (RFC 6164) ve /128 özel durum olarak işlenir."
                    )
                    print(f"{GREEN}[Alt Ağ Bilgileri]{RESET}")
                    print(f"  {CYAN}IP Sürümü           {RESET}: IPv{info['version']}")
                    print(f"  {CYAN}Ağ Adresi (Network) {RESET}: {info['network']}/{info['prefixlen']}")
                    print(f"  {CYAN}Broadcast Adresi    {RESET}: {broadcast_text}")
                    print(f"  {CYAN}Alt Ağ Maskesi      {RESET}: {info['netmask']}")
                    print(f"  {CYAN}Host (Wildcard) Mask{RESET}: {info['hostmask']}")
                    print(f"  {CYAN}Toplam Adres Sayısı {RESET}: {info['total_addresses']}")
                    print(f"  {CYAN}Kullanılabilir Host {RESET}: {info['usable_hosts']}")
                    print(f"  {CYAN}İlk Host            {RESET}: {info['first_host']}")
                    print(f"  {CYAN}Son Host            {RESET}: {info['last_host']}")
                except ValueError as exc:
                    print(f"{RED}[!] Hata: {exc}{RESET}")
                except (KeyboardInterrupt, EOFError):
                    print(f"\n{YELLOW}[!] İşlem iptal edildi.{RESET}")
                _pause()
                break

            if choice == "2":
                try:
                    ip_str = ask_non_empty("Kontrol edilecek IP adresi: ")
                    cidr = ask_non_empty("Hedef CIDR bloğu: ")
                    inside = is_ip_in_subnet(ip_str, cidr)
                    print(
                        f"\n{YELLOW}[Açıklama]{RESET} IP sürümü uyuşmazsa (IPv4 vs IPv6) adres alt ağa ait sayılmaz."
                    )
                    if inside:
                        print(f"{GREEN}[EVET]{RESET} {ip_str} adresi {cidr} alt ağına aittir.")
                    else:
                        print(f"{YELLOW}[HAYIR]{RESET} {ip_str} adresi {cidr} alt ağına ait değildir.")
                except ValueError as exc:
                    print(f"{RED}[!] Hata: {exc}{RESET}")
                except (KeyboardInterrupt, EOFError):
                    print(f"\n{YELLOW}[!] İşlem iptal edildi.{RESET}")
                _pause()
                break

            print(f"{RED}[!] Geçersiz ID{RESET}")
