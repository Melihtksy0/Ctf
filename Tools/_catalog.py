"""
Araç katalog sabitleri, paket eşlemeleri, beklenen wordlist listeleri ve
etkileşimli (TTY) araç tanımları.
"""

from __future__ import annotations

import os
from pathlib import Path

REQUIRED_TOOLS: list[tuple[str, str]] = [
    ("nmap", "Keşif / Port ve servis tarama"),
    ("whois", "Keşif / Alan adı ve IP kaydı"),
    ("dig", "Keşif / DNS sorgulama"),
    ("nc", "Ağ / Netcat bağlantı ve dinleme"),
    ("ping", "Ağ / Erişilebilirlik testi"),
    ("tracert" if os.name == "nt" else "traceroute", "Ağ / Rota izleme"),
    ("gobuster", "Web keşfi / Dizin, DNS ve vhost tarama"),
    ("medusa", "Brute force / Çoklu protokol parola deneme"),
    ("hydra", "Brute force / Servis ve form parola deneme"),
    ("msfconsole", "Exploitation / Metasploit Framework"),
    ("msfvenom", "Payload / Shellcode ve payload üretimi"),
    ("hash-identifier", "Kripto / Hash türü tespiti"),
    ("hashid", "Kripto / Hash algoritması analizi"),
    ("john", "Kripto / Parola hash kırma"),
    ("exiftool", "Steganografi / Dosya metadata analizi"),
    ("steghide", "Steganografi / Veri gizleme ve çıkarma"),
    ("stegcracker", "Steganografi / Steghide parola kırma"),
    ("sqlmap", "Enjeksiyon / Otomatik SQL enjeksiyonu"),
    ("commix", "Enjeksiyon / Komut enjeksiyonu testi"),
    ("weevely", "Web shell / PHP arka kapı aracı"),
    ("openvpn", "VPN / Lab ağına bağlanma"),
]

APT_PACKAGES: dict[str, str] = {
    "nmap": "nmap",
    "whois": "whois",
    "dig": "dnsutils",
    "nc": "netcat-traditional",
    "ping": "iputils-ping",
    "traceroute": "traceroute",
    "gobuster": "gobuster",
    "medusa": "medusa",
    "hydra": "hydra",
    "msfconsole": "metasploit-framework",
    "msfvenom": "metasploit-framework",
    "hash-identifier": "hash-identifier",
    "hashid": "hashid",
    "john": "john",
    "exiftool": "libimage-exiftool-perl",
    "steghide": "steghide",
    "stegcracker": "stegcracker",
    "sqlmap": "sqlmap",
    "commix": "commix",
    "weevely": "weevely",
    "openvpn": "openvpn",
}

EXPECTED_WORDLISTS: list[str] = [
    "common.txt",
    "DirBuster-2007_directory-list-2.3-small.txt",
    "DirBuster-2007_directory-list-2.3-medium.txt",
    "DirBuster-2007_directory-list-2.3-big.txt",
    "raft-large-directories.txt",
    "raft-large-files.txt",
    "subdomains-top1million-5000.txt",
    "subdomains-top1million-20000.txt",
    "top-usernames-shortlist.txt",
    "fasttrack.txt",
    "top-passwords-shortlist.txt",
    "500-worst-passwords.txt",
    "10k-most-common.txt",
    "rockyou.txt",
]

PASS_WORDLISTS: list[tuple[str, str]] = [
    ("1", "fasttrack.txt"),
    ("2", "top-passwords-shortlist.txt"),
    ("3", "500-worst-passwords.txt"),
    ("4", "10k-most-common.txt"),
    ("5", "rockyou.txt"),
]

# Etkileşimli (TTY) araçlar --save-output modunda PIPE ile yönlendirilmez.
INTERACTIVE_TOOLS: set[str] = {
    "msfconsole",
    "openvpn",
    "nc",
    "hash-identifier",
    "weevely",
    "steghide",
}

# Yerel Wordlist/ içinde bulunamayan dosyalar için sistem fallback dizinleri
SYSTEM_WORDLIST_DIRS: list[Path] = [
    Path("/usr/share/wordlists"),
    Path("/usr/share/seclists/Discovery/Web-Content"),
    Path("/usr/share/seclists/Discovery/DNS"),
    Path("/usr/share/seclists/Passwords"),
    Path("/usr/share/seclists/Usernames"),
]
