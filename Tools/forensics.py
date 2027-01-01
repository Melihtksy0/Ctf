"""
FORENSICS Modülü - Hash, magic bytes, ASCII strings, flag arama, entropi, arşiv ve PNG chunk analizi.
Yalnızca Python standart kütüphanesini kullanır.
"""

from __future__ import annotations

import hashlib
import math
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import struct
import tarfile
import zipfile
import zlib

from Tools.common import (
    CYAN,
    DIM,
    GREEN,
    RED,
    RESET,
    YELLOW,
    ask_file_path,
    ask_optional,
    clear_output_area,
    print_module_header,
)

CHUNK_SIZE = 64 * 1024
DEFAULT_MIN_STR_LEN = 4
DEFAULT_MAX_BYTES = 5 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = 10_000
MAX_PNG_TEXT_BYTES = 1024 * 1024
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"

FLAG_PATTERN = re.compile(r"(?:flag|ctf|thm|htb)\{[^}\r\n]+\}", re.IGNORECASE)

# (tür adı, başlangıç ofseti, imza baytları, beklenen uzantılar)
MAGIC_SIGNATURES: list[tuple[str, int, bytes, tuple[str, ...]]] = [
    ("PNG", 0, b"\x89PNG\r\n\x1a\n", (".png",)),
    ("JPEG", 0, b"\xff\xd8\xff", (".jpg", ".jpeg", ".jpe")),
    ("GIF", 0, b"GIF87a", (".gif",)),
    ("GIF", 0, b"GIF89a", (".gif",)),
    ("PDF", 0, b"%PDF-", (".pdf",)),
    ("7z", 0, b"7z\xbc\xaf\x27\x1c", (".7z",)),
    ("GZIP", 0, b"\x1f\x8b", (".gz", ".gzip", ".tgz")),
    ("ZIP", 0, b"PK\x03\x04", (".zip", ".jar", ".docx", ".xlsx", ".pptx", ".apk", ".odt", ".ods", ".epub")),
    ("ZIP", 0, b"PK\x05\x06", (".zip", ".jar", ".docx", ".xlsx", ".pptx", ".apk", ".odt", ".ods", ".epub")),
    ("ZIP", 0, b"PK\x07\x08", (".zip", ".jar", ".docx", ".xlsx", ".pptx", ".apk", ".odt", ".ods", ".epub")),
    ("ELF", 0, b"\x7fELF", (".elf", ".so", ".o", "")),
    ("PE/EXE", 0, b"MZ", (".exe", ".dll", ".sys", ".scr", ".ocx")),
    ("SQLite", 0, b"SQLite format 3\x00", (".sqlite", ".sqlite3", ".db", ".db3")),
    ("TAR", 257, b"ustar", (".tar",)),
    ("MP3", 0, b"ID3", (".mp3",)),
]

OPTIONS = [
    ("1", "Hash Hesapla (MD5/SHA1/SHA256/SHA512) : 64KB bloklarla dosya özeti çıkarır"),
    ("2", "Magic Bytes / Uzantı Kontrolü        : Dosya başlığından gerçek türü tespit eder"),
    ("3", "ASCII Strings Çıkar                  : Yazdırılabilir dizileri güvenli sınırla okur"),
    ("4", "Flag Kalıbı Ara                      : flag{}, CTF{}, THM{}, HTB{} eşleşmelerini bulur"),
    ("5", "Hızlı Tam Analiz                     : Hash + Magic Bytes + Flag taraması"),
    ("6", "Shannon Entropi Analizi              : Sıkıştırılmış/şifreli veri tahmini (0.0-8.0)"),
    ("7", "Güvenli Arşiv İnceleme (ZIP/TAR)     : Çıkarmadan listele, ZipSlip/şifre uyar"),
    ("8", "PNG Chunk & Ek Veri İnceleyici       : Chunk, tEXt/iTXt ve IEND sonrası veri"),
]


def compute_file_hashes(path: str | Path) -> dict[str, str]:
    """Dosyanın MD5, SHA1, SHA256 ve SHA512 özetlerini 64KB bloklarla hesaplar."""
    file_path = Path(path)
    hashers = {
        "md5": hashlib.md5(),
        "sha1": hashlib.sha1(),
        "sha256": hashlib.sha256(),
        "sha512": hashlib.sha512(),
    }
    with file_path.open("rb") as handle:
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            for hasher in hashers.values():
                hasher.update(chunk)
    return {name: hasher.hexdigest() for name, hasher in hashers.items()}


def identify_magic_bytes(path: str | Path) -> dict[str, object]:
    """Dosya imzasını (magic bytes) kontrol eder ve uzantı uyuşmazlığını raporlar."""
    file_path = Path(path)
    with file_path.open("rb") as handle:
        header = handle.read(512)

    extension = file_path.suffix.lower()
    header_hex = " ".join(f"{byte:02x}" for byte in header[:16])

    detected = "Bilinmiyor"
    expected_exts: tuple[str, ...] = ()

    if len(header) >= 12 and header[:4] == b"RIFF" and header[8:12] == b"WAVE":
        detected = "WAV"
        expected_exts = (".wav",)
    else:
        for file_type, offset, sig, exts in MAGIC_SIGNATURES:
            if len(header) >= offset + len(sig) and header[offset : offset + len(sig)] == sig:
                detected = file_type
                expected_exts = exts
                break

    if detected == "Bilinmiyor" and len(header) >= 2:
        if header[0] == 0xFF and (header[1] & 0xE0) == 0xE0:
            detected = "MP3"
            expected_exts = (".mp3",)

    mismatch = detected != "Bilinmiyor" and extension not in expected_exts

    return {
        "detected": detected,
        "extension": extension,
        "mismatch": mismatch,
        "header_hex": header_hex,
    }


def extract_strings(
    path: str | Path,
    min_len: int = DEFAULT_MIN_STR_LEN,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> list[str]:
    """Dosyadan yazdırılabilir ASCII dizilerini güvenli bayt sınırı içinde çıkarır."""
    if min_len < 1:
        raise ValueError("Minimum dizi uzunluğu en az 1 olmalıdır.")
    if max_bytes < 0:
        raise ValueError("Maksimum okunacak bayt değeri negatif olamaz.")

    file_path = Path(path)
    results: list[str] = []
    current = bytearray()
    remaining = max_bytes

    with file_path.open("rb") as handle:
        while remaining > 0:
            chunk = handle.read(min(CHUNK_SIZE, remaining))
            if not chunk:
                break
            remaining -= len(chunk)
            for byte in chunk:
                if 0x20 <= byte <= 0x7E:
                    current.append(byte)
                else:
                    if len(current) >= min_len:
                        results.append(current.decode("ascii"))
                    current.clear()

    if len(current) >= min_len:
        results.append(current.decode("ascii"))

    return results


def find_flag_patterns(strings_list: list[str]) -> list[str]:
    """Verilen metin listesinde flag/CTF/THM/HTB kalıplarını tekilleştirip döndürür."""
    seen: set[str] = set()
    matches: list[str] = []
    for line in strings_list:
        for found in FLAG_PATTERN.findall(line):
            if found not in seen:
                seen.add(found)
                matches.append(found)
    return matches


def compute_shannon_entropy(path: str | Path) -> dict[str, object]:
    """Dosyanın Shannon entropisini (0.0-8.0) 64KB chunk'larla hesaplar."""
    file_path = Path(path)
    counts = [0] * 256
    size = 0

    with file_path.open("rb") as handle:
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            size += len(chunk)
            for byte in chunk:
                counts[byte] += 1

    if size == 0:
        return {
            "entropy": 0.0,
            "size": 0,
            "interpretation": "Boş dosya (veri yok).",
        }

    entropy = -sum((count / size) * math.log2(count / size) for count in counts if count > 0)
    if entropy >= 7.5:
        interpretation = "Yüksek entropi — sıkıştırılmış, şifreli veya rastgele veri olabilir."
    elif entropy >= 5.5:
        interpretation = "Orta entropi — derlenmiş ikili dosya, medya veya karışık veri olabilir."
    else:
        interpretation = "Düşük entropi — düz metin, yapılandırılmış veya bol tekrarlı veri olabilir."

    return {
        "entropy": round(entropy, 4),
        "size": size,
        "interpretation": interpretation,
    }


def _is_suspicious_archive_path(name: str) -> bool:
    """Arşiv giriş yolunda ZipSlip / path-traversal veya mutlak yol riski arar."""
    if not name:
        return False
    normalized = name.replace("\\", "/")
    if normalized.startswith("/"):
        return True
    if PureWindowsPath(name).drive or re.match(r"^[A-Za-z]:", name):
        return True
    if ".." in normalized.split("/"):
        return True
    if ".." in PurePosixPath(name).parts or ".." in PureWindowsPath(name).parts:
        return True
    return False


def inspect_archive(path: str | Path) -> dict[str, object]:
    """ZIP veya TAR arşivini çıkarmadan güvenli biçimde inceler."""
    file_path = Path(path)
    entries: list[dict[str, object]] = []
    encrypted_entries: list[str] = []
    suspicious_paths: list[str] = []
    total_entries = 0
    truncated = False

    if zipfile.is_zipfile(file_path):
        fmt = "zip"
        try:
            with zipfile.ZipFile(file_path, "r") as zf:
                infos = zf.infolist()
                total_entries = len(infos)
                for info in infos:
                    if len(entries) >= MAX_ARCHIVE_ENTRIES:
                        truncated = True
                        break
                    is_encrypted = bool(info.flag_bits & 0x1)
                    is_suspicious = _is_suspicious_archive_path(info.filename)
                    if is_encrypted:
                        encrypted_entries.append(info.filename)
                    if is_suspicious:
                        suspicious_paths.append(info.filename)
                    entries.append(
                        {
                            "name": info.filename,
                            "size": info.file_size,
                            "compressed_size": info.compress_size,
                            "is_dir": info.is_dir(),
                            "encrypted": is_encrypted,
                            "suspicious": is_suspicious,
                        }
                    )
        except (zipfile.BadZipFile, EOFError) as exc:
            raise ValueError(f"Bozuk ZIP arşivi: {exc}") from exc
    elif tarfile.is_tarfile(str(file_path)):
        fmt = "tar"
        try:
            with tarfile.open(file_path, "r:*") as tf:
                for member in tf:
                    total_entries += 1
                    if len(entries) >= MAX_ARCHIVE_ENTRIES:
                        truncated = True
                        continue
                    is_suspicious = _is_suspicious_archive_path(member.name)
                    if (member.issym() or member.islnk()) and _is_suspicious_archive_path(member.linkname):
                        is_suspicious = True
                    if is_suspicious:
                        suspicious_paths.append(member.name)
                    entries.append(
                        {
                            "name": member.name,
                            "size": member.size,
                            "compressed_size": member.size,
                            "is_dir": member.isdir(),
                            "encrypted": False,
                            "suspicious": is_suspicious,
                        }
                    )
        except (tarfile.TarError, EOFError) as exc:
            raise ValueError(f"Bozuk TAR arşivi: {exc}") from exc
    else:
        raise ValueError("Desteklenmeyen veya bozuk arşiv biçimi (yalnızca ZIP ve TAR desteklenir).")

    return {
        "format": fmt,
        "entries": entries,
        "encrypted_entries": encrypted_entries,
        "suspicious_paths": suspicious_paths,
        "total_entries": total_entries,
        "truncated": truncated,
    }


def _parse_png_text_chunk(chunk_type: str, data: bytes) -> dict[str, str]:
    """PNG tEXt veya iTXt chunk içeriğini güvenli şekilde çözer."""
    if chunk_type == "tEXt":
        if b"\x00" in data:
            kw_raw, text_raw = data.split(b"\x00", 1)
            return {
                "type": chunk_type,
                "keyword": kw_raw.decode("latin-1", errors="replace"),
                "text": text_raw.decode("latin-1", errors="replace"),
            }
        return {"type": chunk_type, "keyword": "", "text": data.decode("latin-1", errors="replace")}

    # iTXt biçimi: keyword\0 + comp_flag(1) + comp_method(1) + lang\0 + translated_kw\0 + text
    null_idx = data.find(b"\x00")
    if null_idx == -1 or null_idx + 2 >= len(data):
        return {"type": chunk_type, "keyword": "", "text": data.decode("utf-8", errors="replace")}

    keyword = data[:null_idx].decode("latin-1", errors="replace")
    comp_flag = data[null_idx + 1]
    pos = null_idx + 3
    lang_end = data.find(b"\x00", pos)
    if lang_end == -1:
        return {"type": chunk_type, "keyword": keyword, "text": ""}
    trans_end = data.find(b"\x00", lang_end + 1)
    if trans_end == -1:
        return {"type": chunk_type, "keyword": keyword, "text": ""}

    payload = data[trans_end + 1 :]
    if comp_flag == 1:
        try:
            decomp = zlib.decompressobj()
            text_bytes = decomp.decompress(payload, MAX_PNG_TEXT_BYTES)
        except zlib.error:
            return {"type": chunk_type, "keyword": keyword, "text": "(sıkıştırılmış iTXt çözülemedi)"}
    else:
        text_bytes = payload
    return {
        "type": chunk_type,
        "keyword": keyword,
        "text": text_bytes.decode("utf-8", errors="replace"),
    }


def inspect_png_chunks(path: str | Path) -> dict[str, object]:
    """PNG chunk listesini, tEXt/iTXt kayıtlarını ve IEND sonrası ek veri baytını inceler."""
    file_path = Path(path)
    chunks: list[dict[str, object]] = []
    text_entries: list[dict[str, str]] = []
    trailing_bytes = 0
    iend_found = False

    with file_path.open("rb") as handle:
        handle.seek(0, 2)
        file_size = handle.tell()
        handle.seek(0)

        signature = handle.read(8)
        if signature != PNG_SIGNATURE:
            raise ValueError("Geçerli bir PNG dosyası değil (PNG imzası eşleşmiyor).")

        while True:
            offset = handle.tell()
            header = handle.read(8)
            if not header:
                break
            if len(header) < 8:
                raise ValueError(f"Kesilmiş PNG chunk başlığı (ofset={offset}).")

            length, raw_type = struct.unpack(">I4s", header)
            if offset + 12 + length > file_size:
                raise ValueError(f"Bozuk PNG chunk uzunluğu ({length}, ofset={offset}).")

            chunk_type = raw_type.decode("ascii", errors="replace")
            chunks.append({"type": chunk_type, "length": length, "offset": offset})

            if chunk_type in ("tEXt", "iTXt") and length <= MAX_PNG_TEXT_BYTES:
                data = handle.read(length)
                text_entries.append(_parse_png_text_chunk(chunk_type, data))
                handle.seek(4, 1)  # CRC atla
            else:
                handle.seek(length + 4, 1)  # veri + CRC atla

            if chunk_type == "IEND":
                iend_found = True
                trailing_bytes = max(0, file_size - handle.tell())
                break

    return {
        "size": file_size,
        "chunks": chunks,
        "text_entries": text_entries,
        "trailing_bytes": trailing_bytes,
        "iend_found": iend_found,
    }


def _pause() -> None:
    """Kullanıcıdan Enter bekler."""
    try:
        input(f"\n{DIM}[Devam etmek için Enter'a basın...]{RESET}")
    except (KeyboardInterrupt, EOFError):
        pass


def _print_hashes(file_path: str) -> None:
    """Dosya hash sonuçlarını ekrana yazdırır."""
    hashes = compute_file_hashes(file_path)
    print(f"\n{YELLOW}[Açıklama]{RESET} Hash değerleri dosya bütünlüğünü ve bilinen zararlı/CTF dosyalarını doğrulamak için kullanılır.")
    print(f"{GREEN}[Hash Sonuçları - {file_path}]{RESET}")
    for algo, digest in hashes.items():
        print(f"  {CYAN}{algo.upper():<7}{RESET}: {digest}")


def _print_magic(file_path: str) -> None:
    """Magic bytes sonucunu ekrana yazdırır."""
    info = identify_magic_bytes(file_path)
    detected = info["detected"]
    ext = info["extension"] or "(uzantısız)"
    mismatch = bool(info["mismatch"])
    header_hex = info["header_hex"]

    print(f"\n{YELLOW}[Açıklama]{RESET} Dosya uzantısı değiştirilmiş olabilir; gerçek tür ilk baytlardaki imzadan anlaşılır.")
    print(f"{GREEN}[Magic Bytes - {file_path}]{RESET}")
    print(f"  {CYAN}Tespit Edilen Tür{RESET} : {detected}")
    print(f"  {CYAN}Dosya Uzantısı   {RESET} : {ext}")
    print(f"  {CYAN}İlk 16 Bayt (Hex){RESET} : {header_hex}")
    if mismatch:
        print(
            f"  {RED}[!] UYARI: Uzantı ({ext}) ile tespit edilen tür ({detected}) uyuşmuyor! "
            f"Gizlenmiş veya yeniden adlandırılmış dosya olabilir.{RESET}"
        )


def _handle_file_error(exc: Exception, file_path: str) -> None:
    """Dosya okuma hatalarını anlaşılır Türkçe mesajla yazdırır."""
    if isinstance(exc, PermissionError):
        print(f"{RED}[!] Dosyaya erişim izni yok: {file_path}{RESET}")
    elif isinstance(exc, FileNotFoundError):
        print(f"{RED}[!] Dosya bulunamadı: {file_path}{RESET}")
    elif isinstance(exc, OSError):
        print(f"{RED}[!] Dosya okunurken sistem hatası oluştu ({file_path}): {exc}{RESET}")
    else:
        print(f"{RED}[!] İşlem/Biçim hatası: {exc}{RESET}")


def run() -> None:
    """Forensics Yardımcı menüsünü çalıştırır."""
    while True:
        clear_output_area()
        print_module_header(
            category_title="FORENSICS (Dosya Analizi & Flag Arama)",
            description="Harici araç gerektirmeden dosya özeti, imza doğrulaması, strings ve flag kalıbı taraması yapar.",
            options=OPTIONS,
        )

        while True:
            try:
                choice = input("Seçim (ID): ").strip().lower()
            except (KeyboardInterrupt, EOFError):
                return

            if choice in ("0", "q"):
                return

            if choice not in ("1", "2", "3", "4", "5", "6", "7", "8"):
                print(f"{RED}[!] Geçersiz ID{RESET}")
                continue

            try:
                file_path = ask_file_path("Analiz edilecek dosya yolu: ")
            except (KeyboardInterrupt, EOFError):
                print(f"\n{YELLOW}[!] İşlem iptal edildi.{RESET}")
                _pause()
                break

            try:
                if choice == "1":
                    _print_hashes(file_path)
                elif choice == "2":
                    _print_magic(file_path)
                elif choice == "3":
                    min_raw = ask_optional(f"Minimum dizi uzunluğu (varsayılan: {DEFAULT_MIN_STR_LEN}): ")
                    min_len = int(min_raw) if min_raw else DEFAULT_MIN_STR_LEN
                    strings_list = extract_strings(file_path, min_len=min_len)
                    print(
                        f"\n{YELLOW}[Açıklama]{RESET} İlk {DEFAULT_MAX_BYTES // (1024 * 1024)} MB içinde "
                        f"en az {min_len} karakterlik yazdırılabilir ASCII dizileri listelenir."
                    )
                    print(f"{GREEN}[Bulunan Dizi Sayısı: {len(strings_list)}]{RESET}")
                    preview_limit = 50
                    for line in strings_list[:preview_limit]:
                        print(f"  {line}")
                    if len(strings_list) > preview_limit:
                        print(f"  {DIM}... ({len(strings_list) - preview_limit} ek satır gizlendi){RESET}")
                elif choice == "4":
                    strings_list = extract_strings(file_path)
                    flags = find_flag_patterns(strings_list)
                    print(
                        f"\n{YELLOW}[Açıklama]{RESET} flag{{}}, CTF{{}}, THM{{}} ve HTB{{}} kalıpları "
                        "büyük/küçük harf duyarsız olarak aranır."
                    )
                    if flags:
                        print(f"{GREEN}[Bulunan Flag Adayları ({len(flags)})]{RESET}")
                        for item in flags:
                            print(f"  {CYAN}*{RESET} {item}")
                    else:
                        print(f"{YELLOW}[!] Bilinen bir flag kalıbı bulunamadı.{RESET}")
                elif choice == "5":
                    _print_hashes(file_path)
                    _print_magic(file_path)
                    strings_list = extract_strings(file_path)
                    flags = find_flag_patterns(strings_list)
                    print(f"\n{GREEN}[Flag Taraması - İlk {DEFAULT_MAX_BYTES // (1024 * 1024)} MB]{RESET}")
                    if flags:
                        for item in flags:
                            print(f"  {CYAN}*{RESET} {item}")
                    else:
                        print(f"  {YELLOW}[!] Bilinen bir flag kalıbı bulunamadı.{RESET}")
                elif choice == "6":
                    info = compute_shannon_entropy(file_path)
                    print(
                        f"\n{YELLOW}[Açıklama]{RESET} Shannon entropisi 0.0 (tamamen tekdüze) ile "
                        "8.0 (tamamen rastgele/şifreli/sıkıştırılmış) arasında değer alır."
                    )
                    print(f"{GREEN}[Entropi Analizi - {file_path}]{RESET}")
                    print(f"  {CYAN}Boyut  {RESET}: {info['size']} bayt")
                    print(f"  {CYAN}Entropi{RESET}: {info['entropy']} bit/bayt")
                    print(f"  {CYAN}Yorum  {RESET}: {info['interpretation']}")
                elif choice == "7":
                    info = inspect_archive(file_path)
                    entries = info["entries"]
                    encrypted = info["encrypted_entries"]
                    suspicious = info["suspicious_paths"]
                    print(
                        f"\n{YELLOW}[Açıklama]{RESET} Arşiv diske ÇIKARILMADAN incelenir; "
                        "path-traversal (ZipSlip) ve şifreli girişler işaretlenir."
                    )
                    print(f"{GREEN}[Arşiv İçeriği - {str(info['format']).upper()} ({info['total_entries']} giriş)]{RESET}")
                    preview_limit = 50
                    for entry in entries[:preview_limit]:  # type: ignore[index]
                        tags: list[str] = []
                        if entry["encrypted"]:
                            tags.append(f"{YELLOW}ŞİFRELİ{RESET}")
                        if entry["suspicious"]:
                            tags.append(f"{RED}ŞÜPHELİ YOL{RESET}")
                        suffix = f" [{' | '.join(tags)}]" if tags else ""
                        print(f"  {entry['name']} ({entry['size']} B){suffix}")
                    if len(entries) > preview_limit:  # type: ignore[arg-type]
                        print(f"  {DIM}... ({len(entries) - preview_limit} ek giriş gizlendi){RESET}")  # type: ignore[arg-type]
                    if info["truncated"]:
                        print(f"  {YELLOW}[!] Güvenlik sınırı ({MAX_ARCHIVE_ENTRIES}) nedeniyle liste kesildi.{RESET}")
                    if encrypted:
                        print(f"  {YELLOW}[!] Şifreli giriş sayısı: {len(encrypted)}{RESET}")  # type: ignore[arg-type]
                    if suspicious:
                        print(f"  {RED}[!] ZipSlip / Şüpheli yol sayısı: {len(suspicious)}{RESET}")  # type: ignore[arg-type]
                elif choice == "8":
                    info = inspect_png_chunks(file_path)
                    chunks = info["chunks"]
                    text_entries = info["text_entries"]
                    trailing = int(info["trailing_bytes"])  # type: ignore[arg-type]
                    print(
                        f"\n{YELLOW}[Açıklama]{RESET} PNG chunk yapısı, gizli tEXt/iTXt metinleri ve "
                        "IEND sonrasına eklenmiş (stego/ek) veriler kontrol edilir."
                    )
                    print(f"{GREEN}[PNG Analizi - {info['size']} bayt, {len(chunks)} chunk]{RESET}")  # type: ignore[arg-type]
                    for chunk in chunks[:40]:  # type: ignore[index]
                        print(f"  {CYAN}{chunk['type']:<4}{RESET} | ofset={chunk['offset']:<8} | uzunluk={chunk['length']}")
                    if len(chunks) > 40:  # type: ignore[arg-type]
                        print(f"  {DIM}... ({len(chunks) - 40} ek chunk gizlendi){RESET}")  # type: ignore[arg-type]
                    if text_entries:
                        print(f"\n{GREEN}[Metin Kayıtları (tEXt/iTXt): {len(text_entries)}]{RESET}")  # type: ignore[arg-type]
                        for item in text_entries:  # type: ignore[union-attr]
                            print(f"  {CYAN}{item['type']} ({item['keyword']}){RESET}: {item['text'][:200]}")
                    else:
                        print(f"  {DIM}tEXt/iTXt metin kaydı bulunamadı.{RESET}")
                    if trailing > 0:
                        print(f"  {RED}[!] UYARI: IEND sonrasında {trailing} bayt ek veri (trailing data) bulundu!{RESET}")
                    elif not info["iend_found"]:
                        print(f"  {YELLOW}[!] UYARI: IEND chunk bulunamadı (dosya eksik olabilir).{RESET}")
                    else:
                        print(f"  {GREEN}IEND sonrası ek veri yok.{RESET}")
            except (PermissionError, FileNotFoundError, OSError, ValueError) as exc:
                _handle_file_error(exc, file_path)
            except (KeyboardInterrupt, EOFError):
                print(f"\n{YELLOW}[!] İşlem iptal edildi.{RESET}")

            _pause()
            break
