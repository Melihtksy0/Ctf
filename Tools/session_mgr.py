"""
SESSION MANAGER Modülü - CTF oturum klasörü, not alma, komut geçmişi ve write-up taslağı yönetimi.
Tamamen Python standart kütüphanesi ile çalışır ve Tools.common oturum sözleşmesini kullanır.
"""

from __future__ import annotations

import datetime
import html
import json
from pathlib import Path
import re

from Tools import common
from Tools.common import (
    BOLD,
    CYAN,
    DIM,
    GREEN,
    PURPLE,
    RED,
    RESET,
    YELLOW,
    ask_non_empty,
    clear_output_area,
    print_module_header,
)

_WINDOWS_RESERVED_NAMES = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}

_MAX_SESSION_NAME_LEN = 64

OPTIONS = [
    ("1", "Oturum Başlat / Değiştir : sessions/<isim>/ klasörü ve notes.md oluşturur"),
    ("2", "Not Ekle                 : Aktif oturumu gösterir ve notes.md'ye not ekler"),
    ("3", "Komut Geçmişi            : Aktif oturum veya genel history log satırlarını listeler"),
    ("4", "Write-up Taslağı Oluştur : notes.md ve komut geçmişinden writeup.md üretir"),
    ("5", "Aktif Oturumu Kapat      : Oturum bağlamını temizler (dosyalar silinmez)"),
    ("6", "Oturumları Listele & Geç : Mevcut oturumları listeler ve tek tuşla geçiş yapar"),
    ("7", "Oturum İçi Arama         : notes.md ve history.log içinde metin arar"),
    ("8", "Rapor Dışa Aktar         : XSS-güvenli writeup.html veya report.json üretir"),
]


def sanitize_session_name(name: str) -> str:
    """
    Oturum adını path traversal (.., /, \\) ve geçersiz karakterlerden temizler.
    Temizleme sonrası geçerli bir isim kalmazsa ValueError fırlatır.
    """
    if not isinstance(name, str):
        raise ValueError("Oturum adı metin olmalıdır.")

    cleaned = name.strip()
    if not cleaned:
        raise ValueError("Oturum adı boş bırakılamaz.")

    # Yol ayırıcılarını ve geçersiz karakterleri tireye çevir, '://' / '..' dizilerini temizle.
    cleaned = cleaned.replace("\\", "-").replace("/", "-")
    while ".." in cleaned:
        cleaned = cleaned.replace("..", "-")
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", cleaned)
    cleaned = re.sub(r"-{2,}", "-", cleaned)
    cleaned = re.sub(r"_{2,}", "_", cleaned)
    cleaned = cleaned.strip(" .-_")

    while ".." in cleaned:
        cleaned = cleaned.replace("..", "")
    cleaned = cleaned.strip(" .-_")

    if len(cleaned) > _MAX_SESSION_NAME_LEN:
        cleaned = cleaned[:_MAX_SESSION_NAME_LEN].rstrip(" .-_")

    if not cleaned or cleaned in (".", ".."):
        raise ValueError("Oturum adı geçersiz karakterlerden oluşuyor veya boş kaldı.")

    stem = cleaned.split(".")[0].upper()
    if stem in _WINDOWS_RESERVED_NAMES:
        raise ValueError(f"Oturum adı sistem tarafından ayrılmış bir isim olamaz: {cleaned}")

    return cleaned


def _default_notes_template(session_name: str, created_at: str) -> str:
    """Yeni oturum için başlangıç notes.md şablonunu döndürür."""
    return (
        f"# {session_name} - CTF Notları\n\n"
        f"- **Oluşturulma:** {created_at}\n"
        f"- **Hedef / IP:** \n"
        f"- **Platform / Zorluk:** \n\n"
        f"## Keşif ve Enum\n\n"
        f"- \n\n"
        f"## Bulgular ve Zafiyetler\n\n"
        f"- \n\n"
        f"## Flag / Kanıt\n\n"
        f"- **User:** \n"
        f"- **Root:** \n\n"
        f"## Zaman Damgalı Notlar\n\n"
    )


def _resolve_session_target(session_dir: Path | None) -> tuple[str, Path]:
    """Verilen veya aktif oturum için (oturum_adı, oturum_dizini) döndürür."""
    active = common.get_active_session()
    if session_dir is not None:
        target_dir = Path(session_dir)
        if active is not None and Path(active[1]).resolve() == target_dir.resolve():
            return active[0], target_dir
        return target_dir.name, target_dir

    if active is None:
        raise ValueError("Aktif bir CTF oturumu yok. Önce bir oturum başlatın.")
    return active[0], Path(active[1])


def start_session(name: str, base_dir: Path | None = None) -> tuple[str, Path]:
    """
    base_dir veya common.SESSIONS_DIR altında <safe_name>/ klasörü ve başlangıç
    notes.md şablonu oluşturur (mevcut notes.md korunur), aktif oturumu ayarlar
    ve (safe_name, session_dir) döndürür.
    """
    safe_name = sanitize_session_name(name)
    root = (Path(base_dir) if base_dir is not None else Path(common.SESSIONS_DIR)).resolve()
    session_dir = (root / safe_name).resolve()

    if session_dir.parent != root:
        raise ValueError("Güvenlik hatası: oturum dizini izin verilen klasörün dışında.")

    session_dir.mkdir(parents=True, exist_ok=True)
    common.fix_ownership(session_dir)
    notes_path = session_dir / "notes.md"
    if not notes_path.exists():
        created_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        notes_path.write_text(_default_notes_template(safe_name, created_at), encoding="utf-8")
        common.fix_ownership(notes_path)

    common.set_active_session(safe_name, session_dir)
    return safe_name, session_dir


def append_note(text: str, session_dir: Path | None = None) -> Path:
    """
    Aktif (veya verilen) oturumdaki notes.md dosyasına zaman damgalı madde ekler
    ve notes.md dosya yolunu döndürür.
    """
    cleaned = text.strip() if isinstance(text, str) else ""
    if not cleaned:
        raise ValueError("Not metni boş bırakılamaz.")

    session_name, target_dir = _resolve_session_target(session_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    common.fix_ownership(target_dir)
    notes_path = target_dir / "notes.md"
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    prefix = ""
    if not notes_path.exists():
        prefix = _default_notes_template(session_name, timestamp)
    else:
        try:
            existing = notes_path.read_text(encoding="utf-8")
        except OSError:
            existing = ""
        if existing and not existing.endswith("\n"):
            prefix = "\n"

    entry = f"{prefix}- [{timestamp}] {cleaned}\n"
    with open(notes_path, "a", encoding="utf-8") as notes_file:
        notes_file.write(entry)
    common.fix_ownership(notes_path)

    return notes_path


def list_session_outputs(session_dir: Path) -> list[Path]:
    """Oturumun outputs/ klasöründeki dosyaları isme göre sıralı döndürür; yoksa [] döner."""
    outputs_dir = Path(session_dir) / "outputs"
    try:
        if not outputs_dir.exists() or not outputs_dir.is_dir():
            return []
        return sorted(
            (entry for entry in outputs_dir.iterdir() if entry.is_file()),
            key=lambda p: (p.name.lower(), p.name),
        )
    except OSError:
        return []


def generate_writeup(session_dir: Path | None = None, history_limit: int = 100) -> Path:
    """
    Oturum adı, tarih, notes.md içeriği ve common.read_history_lines(history_limit)
    çıktısından Markdown writeup.md taslağı oluşturur.
    """
    session_name, target_dir = _resolve_session_target(session_dir)
    limit = max(0, int(history_limit))

    target_dir.mkdir(parents=True, exist_ok=True)
    common.fix_ownership(target_dir)
    notes_path = target_dir / "notes.md"
    if notes_path.exists():
        try:
            notes_content = notes_path.read_text(encoding="utf-8").strip()
        except OSError as exc:
            notes_content = f"*(notes.md okunamadı: {exc})*"
    else:
        notes_content = "*(Henüz notes.md oluşturulmadı.)*"

    history_lines = common.read_history_lines(limit) if limit > 0 else []
    if history_lines:
        history_block = "```text\n" + "\n".join(history_lines) + "\n```"
    else:
        history_block = "*(Henüz kayıtlı komut geçmişi yok.)*"

    output_files = list_session_outputs(target_dir)
    if output_files:
        outputs_block = "\n".join(f"- `outputs/{path.name}`" for path in output_files)
    else:
        outputs_block = "*(Henüz kaydedilen araç çıktısı yok.)*"

    now_text = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    content = (
        f"# {session_name} - CTF Write-up\n\n"
        f"- **Tarih:** {now_text}\n"
        f"- **Oturum Dizini:** `{target_dir}`\n\n"
        f"## 1. Özet\n\n"
        f"*(Makine/soru özeti, zorluk ve ana çözüm fikrini buraya ekleyin.)*\n\n"
        f"## 2. Oturum Notları\n\n"
        f"{notes_content}\n\n"
        f"## 3. Çalıştırılan Komut Geçmişi\n\n"
        f"{history_block}\n\n"
        f"## 4. Kaydedilen Araç Çıktıları\n\n"
        f"{outputs_block}\n\n"
        f"## 5. Bulgular ve İstismar Adımları\n\n"
        f"1. **Keşif:** \n"
        f"2. **Enum:** \n"
        f"3. **İlk Erişim:** \n"
        f"4. **Yetki Yükseltme:** \n\n"
        f"## 6. Flag / Kanıt\n\n"
        f"- **User:** \n"
        f"- **Root:** \n\n"
        f"## 7. Dersler ve Kapanış\n\n"
        f"- \n"
    )

    writeup_path = target_dir / "writeup.md"
    writeup_path.write_text(content, encoding="utf-8")
    common.fix_ownership(writeup_path)
    return writeup_path


def _count_non_empty_lines(path: Path) -> int:
    """Dosyadaki boş olmayan satır sayısını güvenli biçimde döndürür."""
    try:
        if not path.is_file():
            return 0
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return sum(1 for line in fh if line.strip())
    except OSError:
        return 0


def list_sessions(base_dir: Path | None = None) -> list[dict[str, object]]:
    """
    base_dir veya common.SESSIONS_DIR altındaki oturum klasörlerini ada göre sıralı listeler.
    Her öğe: name, path, note_lines, history_lines, has_writeup alanlarını içerir.
    """
    root = Path(base_dir) if base_dir is not None else Path(common.SESSIONS_DIR)
    try:
        if not root.exists() or not root.is_dir():
            return []
        entries = sorted((p for p in root.iterdir() if p.is_dir()), key=lambda p: p.name.lower())
    except OSError:
        return []

    sessions: list[dict[str, object]] = []
    for entry in entries:
        try:
            resolved_path = entry.resolve()
        except OSError:
            resolved_path = entry
        try:
            has_writeup = (entry / "writeup.md").is_file()
        except OSError:
            has_writeup = False

        sessions.append(
            {
                "name": entry.name,
                "path": resolved_path,
                "note_lines": _count_non_empty_lines(entry / "notes.md"),
                "history_lines": _count_non_empty_lines(entry / "history.log"),
                "has_writeup": has_writeup,
            }
        )
    return sessions


def search_session(query: str, session_dir: Path | None = None) -> list[tuple[str, int, str]]:
    """
    Aktif (veya verilen) oturumdaki notes.md ve history.log içinde büyük/küçük harf
    duyarsız arama yapar ve (dosya_adi, satir_no, satir_metni) listesi döndürür.
    """
    if not isinstance(query, str) or not query.strip():
        raise ValueError("Arama sorgusu boş bırakılamaz.")

    _, target_dir = _resolve_session_target(session_dir)
    needle = query.strip().lower()
    matches: list[tuple[str, int, str]] = []

    for filename in ("notes.md", "history.log"):
        file_path = target_dir / filename
        try:
            if not file_path.is_file():
                continue
            with open(file_path, "r", encoding="utf-8", errors="replace") as fh:
                for line_no, raw_line in enumerate(fh, start=1):
                    text = raw_line.rstrip("\r\n")
                    if needle in text.lower():
                        matches.append((filename, line_no, text))
        except OSError:
            continue

    return matches


def _read_session_history(target_dir: Path, session_dir: Path | None, limit: int) -> list[str]:
    """Hedef oturum için son `limit` komut geçmişi satırını güvenli okur."""
    if limit <= 0:
        return []

    history_path = target_dir / "history.log"
    if session_dir is not None:
        try:
            if history_path.is_file():
                with open(history_path, "r", encoding="utf-8", errors="replace") as fh:
                    return [line.rstrip("\r\n") for line in fh if line.strip()][-limit:]
        except OSError:
            return []
        active = common.get_active_session()
        if active is None or Path(active[1]).resolve() != target_dir.resolve():
            return []

    return common.read_history_lines(limit)


def export_session_report(
    fmt: str = "html",
    session_dir: Path | None = None,
    history_limit: int = 100,
) -> Path:
    """
    Aktif (veya verilen) oturumdan XSS-güvenli writeup.html veya yapılandırılmış
    report.json dışa aktarır ve oluşturulan dosya yolunu döndürür.
    """
    normalized_fmt = fmt.strip().lower() if isinstance(fmt, str) else ""
    if normalized_fmt not in ("html", "json"):
        raise ValueError("Geçersiz rapor formatı. 'html' veya 'json' seçin.")

    session_name, target_dir = _resolve_session_target(session_dir)
    limit = max(0, int(history_limit))

    target_dir.mkdir(parents=True, exist_ok=True)
    common.fix_ownership(target_dir)
    notes_path = target_dir / "notes.md"
    notes_content = ""
    if notes_path.exists():
        try:
            notes_content = notes_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            notes_content = ""

    history_lines = _read_session_history(target_dir, session_dir, limit)
    output_files = list_session_outputs(target_dir)
    output_names = [path.name for path in output_files]
    generated_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    if normalized_fmt == "json":
        payload = {
            "session": session_name,
            "generated_at": generated_at,
            "notes": notes_content,
            "history": history_lines,
            "outputs": output_names,
        }
        report_path = target_dir / "report.json"
        report_path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        common.fix_ownership(report_path)
        return report_path

    safe_name = html.escape(session_name, quote=True)
    safe_generated = html.escape(generated_at, quote=True)
    safe_dir = html.escape(str(target_dir), quote=True)
    safe_notes = html.escape(
        notes_content.strip() if notes_content.strip() else "(Henüz not eklenmedi.)",
        quote=True,
    )
    safe_history = html.escape(
        "\n".join(history_lines) if history_lines else "(Henüz komut geçmişi yok.)",
        quote=True,
    )
    safe_outputs = html.escape(
        "\n".join(f"outputs/{name}" for name in output_names)
        if output_names
        else "(Henüz kaydedilen araç çıktısı yok.)",
        quote=True,
    )

    html_doc = f"""<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">
<title>{safe_name} - CTF Raporu</title>
<style>
  body {{
    background: #11131a;
    color: #e6e8f0;
    font-family: "Segoe UI", system-ui, -apple-system, sans-serif;
    line-height: 1.55;
    margin: 0;
    padding: 2rem;
  }}
  main {{
    max-width: 960px;
    margin: 0 auto;
    background: #191d28;
    border: 1px solid #2b3145;
    border-radius: 10px;
    padding: 1.75rem 2rem;
  }}
  h1 {{ color: #c084fc; margin-top: 0; }}
  h2 {{ color: #67e8f9; border-bottom: 1px solid #2b3145; padding-bottom: 0.35rem; }}
  .meta {{ color: #9aa3b8; font-size: 0.92rem; margin-bottom: 1.5rem; }}
  pre {{
    background: #0d1017;
    border: 1px solid #262c3d;
    border-radius: 6px;
    padding: 1rem;
    overflow-x: auto;
    white-space: pre-wrap;
    word-break: break-word;
    font-family: Consolas, "Cascadia Code", monospace;
    font-size: 0.9rem;
  }}
</style>
</head>
<body>
<main>
  <h1>{safe_name} — CTF Write-up Raporu</h1>
  <div class="meta">
    <div><strong>Oluşturulma:</strong> {safe_generated}</div>
    <div><strong>Oturum Dizini:</strong> {safe_dir}</div>
  </div>
  <section>
    <h2>Oturum Notları</h2>
    <pre>{safe_notes}</pre>
  </section>
  <section>
    <h2>Komut Geçmişi ({len(history_lines)} satır)</h2>
    <pre>{safe_history}</pre>
  </section>
  <section>
    <h2>Kaydedilen Araç Çıktıları ({len(output_names)} dosya)</h2>
    <pre>{safe_outputs}</pre>
  </section>
</main>
</body>
</html>
"""
    report_path = target_dir / "writeup.html"
    report_path.write_text(html_doc, encoding="utf-8")
    common.fix_ownership(report_path)
    return report_path


def _pause() -> None:
    """Kullanıcıdan Enter bekler."""
    try:
        input(f"\n{DIM}[Devam etmek için Enter'a basın...]{RESET}")
    except (KeyboardInterrupt, EOFError):
        pass


def _print_active_status() -> None:
    """Aktif oturum durumunu kısa satır halinde yazdırır."""
    active = common.get_active_session()
    if active is None:
        print(f"{DIM}Aktif Oturum: {YELLOW}Yok{RESET}")
    else:
        name, path = active
        print(f"{CYAN}Aktif Oturum:{RESET} {BOLD}{GREEN}{name}{RESET} {DIM}({path}){RESET}")
    print(f"{DIM}Geçmiş Dosyası: {common.get_history_log_path()}{RESET}")
    print("-" * 60)


def _handle_start_session() -> None:
    """Kullanıcıdan oturum adı alıp yeni oturum başlatır veya var olana geçer."""
    try:
        raw_name = ask_non_empty("Oturum adı (örn: htb-lame): ")
    except (KeyboardInterrupt, EOFError):
        return
    try:
        safe_name, session_dir = start_session(raw_name)
    except ValueError as exc:
        print(f"{RED}[!] Oturum başlatılamadı: {exc}{RESET}")
        return
    except OSError as exc:
        print(f"{RED}[!] Oturum klasörü oluşturulamadı: {exc}{RESET}")
        return

    print(f"{GREEN}[+] Aktif oturum ayarlandı:{RESET} {BOLD}{safe_name}{RESET}")
    print(f"{DIM}    Dizin : {session_dir}{RESET}")
    print(f"{DIM}    Notlar: {session_dir / 'notes.md'}{RESET}")


def _handle_append_note() -> None:
    """Aktif oturum bilgisini gösterir ve notes.md dosyasına zaman damgalı not ekler."""
    active = common.get_active_session()
    if active is None:
        print(f"{YELLOW}[!] Aktif oturum yok. Önce '1' ile oturum başlatın.{RESET}")
        return

    name, session_dir = active
    print(f"\n{CYAN}Aktif Oturum:{RESET} {BOLD}{name}{RESET} {DIM}({session_dir}){RESET}")
    try:
        note_text = input("Eklenecek not (iptal için boş bırakın): ").strip()
    except (KeyboardInterrupt, EOFError):
        return

    if not note_text:
        print(f"{DIM}[i] Not ekleme iptal edildi.{RESET}")
        return

    try:
        notes_path = append_note(note_text)
    except (ValueError, OSError) as exc:
        print(f"{RED}[!] Not kaydedilemedi: {exc}{RESET}")
        return

    print(f"{GREEN}[+] Not eklendi:{RESET} {notes_path}")


def _handle_show_history() -> None:
    """Komut geçmişini kullanıcı tarafından belirlenen satır limitiyle listeler."""
    try:
        raw_limit = input("Gösterilecek son satır sayısı [20]: ").strip()
    except (KeyboardInterrupt, EOFError):
        return

    limit = 20
    if raw_limit:
        if raw_limit.isascii() and raw_limit.isdigit() and int(raw_limit) > 0:
            limit = int(raw_limit)
        else:
            print(f"{YELLOW}[!] Geçersiz sayı; varsayılan 20 kullanılıyor.{RESET}")

    lines = common.read_history_lines(limit)
    print(f"\n{BOLD}{PURPLE}=== Komut Geçmişi (Son {limit}) ==={RESET}")
    print(f"{DIM}Kaynak: {common.get_history_log_path()}{RESET}")
    if not lines:
        print(f"{YELLOW}Henüz komut geçmişi yok.{RESET}")
        return

    for idx, line in enumerate(lines, start=1):
        print(f"  {DIM}{idx:>3}.{RESET} {line}")


def _handle_generate_writeup() -> None:
    """Aktif oturum için writeup.md Markdown taslağı oluşturur."""
    active = common.get_active_session()
    if active is None:
        print(f"{YELLOW}[!] Aktif oturum yok. Önce '1' ile oturum başlatın.{RESET}")
        return

    try:
        raw_limit = input("Write-up içine eklenecek geçmiş satır limiti [100]: ").strip()
    except (KeyboardInterrupt, EOFError):
        return

    limit = 100
    if raw_limit:
        if raw_limit.isascii() and raw_limit.isdigit():
            limit = int(raw_limit)
        else:
            print(f"{YELLOW}[!] Geçersiz sayı; varsayılan 100 kullanılıyor.{RESET}")

    try:
        writeup_path = generate_writeup(history_limit=limit)
    except (ValueError, OSError) as exc:
        print(f"{RED}[!] Write-up taslağı oluşturulamadı: {exc}{RESET}")
        return

    print(f"{GREEN}[+] Write-up taslağı oluşturuldu:{RESET} {BOLD}{writeup_path}{RESET}")


def _handle_close_session() -> None:
    """Aktif oturumu kapatır (oturum klasörü ve dosyaları korunur)."""
    active = common.get_active_session()
    if active is None:
        print(f"{DIM}[i] Kapatılacak aktif oturum yok.{RESET}")
        return

    name = active[0]
    common.set_active_session(None)
    print(f"{GREEN}[+] Oturum kapatıldı:{RESET} {name} {DIM}(dosyalar korundu){RESET}")


def _handle_list_sessions() -> None:
    """Mevcut oturumları listeler ve seçilen oturuma hızlı geçiş yapar."""
    sessions = list_sessions()
    print(f"\n{BOLD}{PURPLE}=== Kayıtlı Oturumlar ==={RESET}")
    if not sessions:
        print(f"{YELLOW}Henüz kayıtlı oturum klasörü yok ({common.SESSIONS_DIR}).{RESET}")
        return

    active = common.get_active_session()
    active_path = Path(active[1]).resolve() if active is not None else None

    print(f"{BOLD}{'NO':<4} {'OTURUM ADI':<24} {'NOT':<6} {'GEÇMİŞ':<8} {'WRITE-UP'}{RESET}")
    print("-" * 60)
    for idx, item in enumerate(sessions, start=1):
        name = str(item["name"])
        path = Path(item["path"])
        note_lines = item["note_lines"]
        history_lines = item["history_lines"]
        has_wu = "Evet" if item["has_writeup"] else "Hayır"
        marker = f" {GREEN}(aktif){RESET}" if active_path is not None and path.resolve() == active_path else ""
        print(f"{CYAN}{idx:<4}{RESET} {name:<24} {str(note_lines):<6} {str(history_lines):<8} {has_wu}{marker}")

    try:
        raw_choice = input("\nGeçiş yapılacak oturum NO (iptal için boş bırakın): ").strip()
    except (KeyboardInterrupt, EOFError):
        return

    if not raw_choice:
        return
    if not (raw_choice.isascii() and raw_choice.isdigit()):
        print(f"{RED}[!] Geçersiz numara.{RESET}")
        return

    index = int(raw_choice)
    if not (1 <= index <= len(sessions)):
        print(f"{RED}[!] Aralık dışı oturum numarası.{RESET}")
        return

    selected = sessions[index - 1]
    sel_name = str(selected["name"])
    sel_path = Path(selected["path"])
    common.set_active_session(sel_name, sel_path)
    print(f"{GREEN}[+] Aktif oturum değiştirildi:{RESET} {BOLD}{sel_name}{RESET} {DIM}({sel_path}){RESET}")


def _handle_search_session() -> None:
    """Aktif oturumun notes.md ve history.log dosyalarında arama yapar."""
    active = common.get_active_session()
    if active is None:
        print(f"{YELLOW}[!] Aktif oturum yok. Önce '1' veya '6' ile oturum seçin.{RESET}")
        return

    try:
        query = input("Aranacak kelime (iptal için boş bırakın): ").strip()
    except (KeyboardInterrupt, EOFError):
        return

    if not query:
        print(f"{DIM}[i] Arama iptal edildi.{RESET}")
        return

    try:
        matches = search_session(query)
    except ValueError as exc:
        print(f"{RED}[!] Arama yapılamadı: {exc}{RESET}")
        return

    print(f"\n{BOLD}{PURPLE}=== Arama Sonuçları: '{query}' ({len(matches)} eşleşme) ==={RESET}")
    if not matches:
        print(f"{YELLOW}Eşleşen satır bulunamadı.{RESET}")
        return

    for filename, line_no, text in matches:
        print(f"  {CYAN}{filename}:{line_no}{RESET} {text}")


def _handle_export_report() -> None:
    """Aktif oturumdan HTML veya JSON raporu dışa aktarır."""
    active = common.get_active_session()
    if active is None:
        print(f"{YELLOW}[!] Aktif oturum yok. Önce '1' veya '6' ile oturum seçin.{RESET}")
        return

    try:
        raw_fmt = input("Rapor formatı (html/json) [html]: ").strip().lower()
    except (KeyboardInterrupt, EOFError):
        return
    fmt = raw_fmt or "html"

    try:
        raw_limit = input("Eklenecek geçmiş satır limiti [100]: ").strip()
    except (KeyboardInterrupt, EOFError):
        return

    limit = 100
    if raw_limit:
        if raw_limit.isascii() and raw_limit.isdigit():
            limit = int(raw_limit)
        else:
            print(f"{YELLOW}[!] Geçersiz sayı; varsayılan 100 kullanılıyor.{RESET}")

    try:
        report_path = export_session_report(fmt=fmt, history_limit=limit)
    except (ValueError, OSError) as exc:
        print(f"{RED}[!] Rapor oluşturulamadı: {exc}{RESET}")
        return

    print(f"{GREEN}[+] Rapor dışa aktarıldı:{RESET} {BOLD}{report_path}{RESET}")


def run() -> None:
    """Session Manager menüsünü çalıştırır."""
    while True:
        clear_output_area()
        print_module_header(
            category_title="SESSION MANAGER (Oturum, Not & Write-up)",
            description="CTF oturum klasörlerini, zaman damgalı notları, komut geçmişini ve write-up taslaklarını yönetir.",
            options=OPTIONS,
        )
        _print_active_status()

        while True:
            try:
                choice = input("Seçim (ID): ").strip().lower()
            except (KeyboardInterrupt, EOFError):
                return

            if choice in ("0", "q"):
                return

            if choice == "1":
                _handle_start_session()
                _pause()
                break

            if choice == "2":
                _handle_append_note()
                _pause()
                break

            if choice == "3":
                _handle_show_history()
                _pause()
                break

            if choice == "4":
                _handle_generate_writeup()
                _pause()
                break

            if choice == "5":
                _handle_close_session()
                _pause()
                break

            if choice == "6":
                _handle_list_sessions()
                _pause()
                break

            if choice == "7":
                _handle_search_session()
                _pause()
                break

            if choice == "8":
                _handle_export_report()
                _pause()
                break

            print(f"{RED}[!] Geçersiz ID{RESET}")
