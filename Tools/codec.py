"""
CODEC Modülü - Base64, Base32, Hex, URL, ROT13, Caesar, Binary, XOR, JWT, Morse ve HTML araçları.
Yalnızca Python standart kütüphanesini kullanır.
"""

from __future__ import annotations

import base64
import binascii
import codecs
from datetime import datetime, timezone
import html
import json
import re
import urllib.parse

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
    ("1", "Base64 Encode          : Metni Base64 biçimine kodlar"),
    ("2", "Base64 Decode          : Base64 verisini UTF-8 metnine çözer"),
    ("3", "Base32 Encode          : Metni Base32 biçimine kodlar"),
    ("4", "Base32 Decode          : Base32 verisini UTF-8 metnine çözer"),
    ("5", "Hex Encode             : Metni onaltılık (hex) biçime dönüştürür"),
    ("6", "Hex Decode             : Hex dizesini UTF-8 metnine çözer"),
    ("7", "URL Encode             : Özel karakterleri percent-encoding ile kodlar"),
    ("8", "URL Decode             : Percent-encoded URL verisini çözer"),
    ("9", "ROT13 Dönüşümü         : Harfleri 13 konum kaydırır (simetrik)"),
    ("10", "Caesar Kaydırma        : Verilen kaydırma miktarıyla şifreler/çözer"),
    ("11", "Caesar Brute Force     : 1-25 arası tüm kaydırma sonuçlarını listeler"),
    ("12", "Binary Encode          : Metni 8-bit ikili (0/1) dizilere çevirir"),
    ("13", "Binary Decode          : 8-bit ikili (0/1) veriyi metne çözer"),
    ("14", "XOR Aracı              : Tek bayt brute force veya anahtarla XOR"),
    ("15", "JWT İnceleyici         : İmzayı doğrulamadan Header/Payload çözer"),
    ("16", "Morse & HTML Entity    : Morse kodu ve HTML entity kodlama/çözme"),
]

# İngilizce karakter frekans tablosu (tek bayt XOR puanlaması için)
_ENGLISH_FREQ: dict[str, float] = {
    " ": 13.0,
    "e": 12.7,
    "t": 9.1,
    "a": 8.2,
    "o": 7.5,
    "i": 7.0,
    "n": 6.7,
    "s": 6.3,
    "h": 6.1,
    "r": 6.0,
    "d": 4.3,
    "l": 4.0,
    "c": 2.8,
    "u": 2.8,
    "m": 2.4,
    "w": 2.4,
    "f": 2.2,
    "g": 2.0,
    "y": 2.0,
    "p": 1.9,
    "b": 1.5,
    "v": 1.0,
    "k": 0.8,
    "j": 0.15,
    "x": 0.15,
    "q": 0.10,
    "z": 0.07,
}

MORSE_MAP: dict[str, str] = {
    "A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".",
    "F": "..-.", "G": "--.", "H": "....", "I": "..", "J": ".---",
    "K": "-.-", "L": ".-..", "M": "--", "N": "-.", "O": "---",
    "P": ".--.", "Q": "--.-", "R": ".-.", "S": "...", "T": "-",
    "U": "..-", "V": "...-", "W": ".--", "X": "-..-", "Y": "-.--",
    "Z": "--..",
    "0": "-----", "1": ".----", "2": "..---", "3": "...--", "4": "....-",
    "5": ".....", "6": "-....", "7": "--...", "8": "---..", "9": "----.",
    ".": ".-.-.-", ",": "--..--", "?": "..--..", "'": ".----.", "!": "-.-.--",
    "/": "-..-.", "(": "-.--.", ")": "-.--.-", "&": ".-...", ":": "---...",
    ";": "-.-.-.", "=": "-...-", "+": ".-.-.", "-": "-....-", "_": "..--.-",
    '"': ".-..-.", "$": "...-..-", "@": ".--.-.",
}
REVERSE_MORSE_MAP: dict[str, str] = {code: char for char, code in MORSE_MAP.items()}


def b64_encode(text: str) -> str:
    """UTF-8 metnini Base64 dizesine kodlar."""
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def b64_decode(text: str) -> str:
    """Base64 dizesini doğrular ve UTF-8 metnine çözer."""
    cleaned = "".join(text.split())
    if not cleaned:
        raise ValueError("Base64 girdisi boş olamaz.")
    raw = base64.b64decode(cleaned, validate=True)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Çözülen Base64 verisi geçerli bir UTF-8 metni değil.") from exc


def b32_encode(text: str) -> str:
    """UTF-8 metnini Base32 dizesine kodlar."""
    return base64.b32encode(text.encode("utf-8")).decode("ascii")


def b32_decode(text: str) -> str:
    """Base32 dizesini çözer ve UTF-8 metnine dönüştürür."""
    cleaned = "".join(text.split()).upper()
    if not cleaned:
        raise ValueError("Base32 girdisi boş olamaz.")
    raw = base64.b32decode(cleaned, casefold=True)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Çözülen Base32 verisi geçerli bir UTF-8 metni değil.") from exc


def hex_encode(text: str) -> str:
    """UTF-8 metnini onaltılık (hex) dizeye kodlar."""
    return text.encode("utf-8").hex()


def hex_decode(text: str) -> str:
    """Hex dizesini (boşluklar yok sayılarak) UTF-8 metnine çözer."""
    cleaned = "".join(text.split())
    if not cleaned:
        raise ValueError("Hex girdisi boş olamaz.")
    raw = bytes.fromhex(cleaned)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Çözülen Hex verisi geçerli bir UTF-8 metni değil.") from exc


def url_encode(text: str) -> str:
    """Metindeki özel karakterleri URL percent-encoding biçimine kodlar."""
    return urllib.parse.quote(text, safe="")


def url_decode(text: str) -> str:
    """URL percent-encoding biçimindeki metni çözer."""
    return urllib.parse.unquote(text)


def rot13_transform(text: str) -> str:
    """ASCII harflerine ROT13 dönüşümü uygular."""
    return codecs.encode(text, "rot_13")


def caesar_shift(text: str, shift: int) -> str:
    """ASCII harflerini belirtilen shift değeri kadar kaydırır."""
    offset = shift % 26
    result: list[str] = []
    for ch in text:
        code = ord(ch)
        if 65 <= code <= 90:
            result.append(chr(((code - 65 + offset) % 26) + 65))
        elif 97 <= code <= 122:
            result.append(chr(((code - 97 + offset) % 26) + 97))
        else:
            result.append(ch)
    return "".join(result)


def caesar_bruteforce(text: str) -> list[tuple[int, str]]:
    """1-25 arası tüm Caesar kaydırma olasılıklarını döndürür."""
    return [(shift, caesar_shift(text, shift)) for shift in range(1, 26)]


def binary_encode(text: str) -> str:
    """UTF-8 metnini boşlukla ayrılmış 8-bit ikili baytlara dönüştürür."""
    return " ".join(f"{byte:08b}" for byte in text.encode("utf-8"))


def binary_decode(text: str) -> str:
    """8-bit ikili (0/1) diziyi UTF-8 metnine çözer."""
    stripped = text.strip()
    if not stripped:
        raise ValueError("Binary girdisi boş olamaz.")

    tokens = stripped.split()
    if len(tokens) > 1:
        if any(len(tok) != 8 or any(ch not in "01" for ch in tok) for tok in tokens):
            raise ValueError("Her binary grubu yalnızca 0 ve 1 içeren 8 bit olmalıdır.")
        byte_values = [int(tok, 2) for tok in tokens]
    else:
        bits = tokens[0]
        if any(ch not in "01" for ch in bits):
            raise ValueError("Binary girdisi yalnızca 0 ve 1 karakterlerini içerebilir.")
        if len(bits) % 8 != 0:
            raise ValueError("Binary dize uzunluğu 8'in katı olmalıdır.")
        byte_values = [int(bits[i : i + 8], 2) for i in range(0, len(bits), 8)]

    try:
        return bytes(byte_values).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Çözülen Binary verisi geçerli bir UTF-8 metni değil.") from exc


def xor_bytes(data: bytes, key: bytes) -> bytes:
    """Verilen bayt dizisini tekrarlayan anahtarla XOR işleminden geçirir."""
    if not key:
        raise ValueError("XOR anahtarı boş olamaz.")
    key_len = len(key)
    return bytes(byte ^ key[idx % key_len] for idx, byte in enumerate(data))


def _score_plaintext(raw: bytes) -> float:
    """Tek bayt XOR adayını yazdırılabilir ASCII ve İngilizce frekansına göre puanlar."""
    score = 0.0
    for byte in raw:
        if 0x20 <= byte <= 0x7E:
            ch = chr(byte).lower()
            score += _ENGLISH_FREQ.get(ch, 0.25)
        elif byte in (9, 10, 13):
            score += 0.5
        else:
            score -= 10.0
    return score


def _safe_ascii_preview(raw: bytes) -> str:
    """Yazdırılamayan kontrol baytlarını nokta ile değiştirerek güvenli önizleme üretir."""
    return "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in raw)


def xor_single_byte_bruteforce(data: bytes, top_n: int = 5) -> list[tuple[int, float, str]]:
    """0-255 arası tek bayt XOR denemeleri yapıp en yüksek puanlı top_n sonucu döndürür."""
    if top_n < 1:
        raise ValueError("top_n değeri en az 1 olmalıdır.")
    if not data:
        raise ValueError("XOR verisi boş olamaz.")

    scored: list[tuple[int, float, str]] = []
    for key in range(256):
        candidate = bytes(byte ^ key for byte in data)
        score = _score_plaintext(candidate)
        scored.append((key, round(score, 2), _safe_ascii_preview(candidate)))

    scored.sort(key=lambda item: item[1], reverse=True)
    return scored[:top_n]


def _b64url_decode_json(segment: str, label: str) -> dict[str, object]:
    """Base64URL kodlu JWT bölümünü doğrular ve JSON sözlüğüne çözer."""
    if not segment:
        raise ValueError(f"JWT {label} bölümü boş.")
    padding = "=" * ((4 - len(segment) % 4) % 4)
    try:
        raw = base64.urlsafe_b64decode((segment + padding).encode("ascii"))
        parsed = json.loads(raw.decode("utf-8"))
    except (ValueError, binascii.Error, UnicodeError) as exc:
        raise ValueError(f"JWT {label} bölümü çözülemedi: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"JWT {label} bölümü bir JSON nesnesi olmalıdır.")
    return parsed


def decode_jwt(token: str) -> dict[str, object]:
    """JWT token'ını imza doğrulaması YAPMADAN çevrimdışı çözer."""
    cleaned = token.strip()
    parts = cleaned.split(".")
    if len(parts) != 3:
        raise ValueError("JWT token nokta ile ayrılmış tam 3 bölümden (header.payload.signature) oluşmalıdır.")

    header_b64, payload_b64, sig_b64 = parts
    header = _b64url_decode_json(header_b64, "header")
    payload = _b64url_decode_json(payload_b64, "payload")

    return {
        "header": header,
        "payload": payload,
        "signature_present": bool(sig_b64),
        "alg": header.get("alg"),
        "exp": payload.get("exp"),
        "iat": payload.get("iat"),
        "sub": payload.get("sub"),
    }


def morse_encode(text: str) -> str:
    """Metni (A-Z, 0-9 ve temel noktalama) Morse koduna çevirir."""
    words = text.strip().split()
    if not words:
        raise ValueError("Morse kodlama girdisi boş olamaz.")

    encoded_words: list[str] = []
    for word in words:
        letters: list[str] = []
        for ch in word.upper():
            if ch not in MORSE_MAP:
                raise ValueError(f"Desteklenmeyen Morse karakteri: {ch!r}")
            letters.append(MORSE_MAP[ch])
        encoded_words.append(" ".join(letters))
    return " / ".join(encoded_words)


def morse_decode(code: str) -> str:
    """Morse kodunu metne çözer (kelime ayracı '/' veya 2+ boşluk)."""
    stripped = code.strip()
    if not stripped:
        raise ValueError("Morse çözümleme girdisi boş olamaz.")

    word_groups = [grp for grp in re.split(r"\s*/\s*|\s{2,}", stripped) if grp.strip()]
    decoded_words: list[str] = []
    for group in word_groups:
        chars: list[str] = []
        for token in group.split():
            if token not in REVERSE_MORSE_MAP:
                raise ValueError(f"Bilinmeyen Morse dizisi: {token!r}")
            chars.append(REVERSE_MORSE_MAP[token])
        decoded_words.append("".join(chars))
    return " ".join(decoded_words)


def html_encode(text: str) -> str:
    """Özel HTML karakterlerini entity biçimine dönüştürür."""
    return html.escape(text, quote=True)


def html_decode(text: str) -> str:
    """HTML entity dizilerini özgün karakterlere çözer."""
    return html.unescape(text)


def _format_jwt_ts(value: object) -> str:
    """JWT zaman damgasını (int/float) UTC metniyle biçimlendirir."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            dt = datetime.fromtimestamp(value, tz=timezone.utc)
            return f"{value} ({dt.strftime('%Y-%m-%d %H:%M:%S UTC')})"
        except (OSError, OverflowError, ValueError):
            return str(value)
    return str(value) if value is not None else "(yok)"


def _pause() -> None:
    """Kullanıcıdan Enter bekler."""
    try:
        input(f"\n{DIM}[Devam etmek için Enter'a basın...]{RESET}")
    except (KeyboardInterrupt, EOFError):
        pass


def _print_result(title: str, note: str, output: str) -> None:
    """İşlem açıklamasını ve sonucunu düzenli biçimde yazdırır."""
    print(f"\n{YELLOW}[Açıklama]{RESET} {note}")
    print(f"{GREEN}[{title}]{RESET}\n{output}")


def run() -> None:
    """Codec & Cipher Yardımcı menüsünü çalıştırır."""
    single_ops = {
        "1": (
            "Base64 Encode",
            "Base64, ikili veriyi 64 ASCII karaktere dönüştürür; şifreleme değil kodlamadır.",
            b64_encode,
        ),
        "2": (
            "Base64 Decode",
            "Sonundaki '=' dolgu karakterleri ve geçerli karakter kümesi doğrulanarak çözülür.",
            b64_decode,
        ),
        "3": (
            "Base32 Encode",
            "Base32 yalnızca A-Z ve 2-7 karakterlerini kullanır; büyük/küçük harf duyarsız ortamlarda yaygındır.",
            b32_encode,
        ),
        "4": (
            "Base32 Decode",
            "Base32 verisi büyük harfe çevrilip çözülür; geçersiz karakter veya dolgu hata verir.",
            b32_decode,
        ),
        "5": (
            "Hex Encode",
            "Her bayt iki onaltılık (0-9, a-f) karakter olarak temsil edilir.",
            hex_encode,
        ),
        "6": (
            "Hex Decode",
            "Boşluklar temizlenip bayt çiftleri UTF-8 metnine dönüştürülür.",
            hex_decode,
        ),
        "7": (
            "URL Encode",
            "URL sorgularında güvenli olmayan karakterler %XX biçimine çevrilir.",
            url_encode,
        ),
        "8": (
            "URL Decode",
            "%XX biçimindeki diziler özgün karakterlerine geri dönüştürülür.",
            url_decode,
        ),
        "9": (
            "ROT13",
            "Alfabedeki her harfi 13 adım kaydırır; aynı işlem tekrar uygulanırsa orijinal metin döner.",
            rot13_transform,
        ),
        "12": (
            "Binary Encode",
            "Metnin UTF-8 baytları boşlukla ayrılmış 8-bit ikili gösterime çevrilir.",
            binary_encode,
        ),
        "13": (
            "Binary Decode",
            "Boşluklu veya bitişik 8-bit grupları UTF-8 metnine geri çevrilir.",
            binary_decode,
        ),
    }

    while True:
        clear_output_area()
        print_module_header(
            category_title="CODEC & CIPHER (Kodlama / Şifre Çözme)",
            description="CTF görevlerinde sık kullanılan kodlama ve klasik kaydırma şifreleri (saf Python).",
            options=OPTIONS,
        )

        while True:
            try:
                choice = input("Seçim (ID): ").strip().lower()
            except (KeyboardInterrupt, EOFError):
                return

            if choice in ("0", "q"):
                return

            if choice in single_ops:
                title, note, func = single_ops[choice]
                try:
                    user_text = ask_non_empty("Metin / Veri: ")
                    output = func(user_text)
                    _print_result(title, note, output)
                except (ValueError, binascii.Error) as exc:
                    print(f"{RED}[!] Geçersiz girdi ({title}): {exc}{RESET}")
                except (KeyboardInterrupt, EOFError):
                    print(f"\n{YELLOW}[!] İşlem iptal edildi.{RESET}")
                _pause()
                break

            if choice == "10":
                try:
                    user_text = ask_non_empty("Metin: ")
                    shift_raw = ask_non_empty("Kaydırma miktarı (tam sayı, örn: 3 veya -3): ")
                    shift_val = int(shift_raw)
                    output = caesar_shift(user_text, shift_val)
                    _print_result(
                        f"Caesar (shift={shift_val})",
                        "Pozitif değer ileri, negatif değer geri kaydırır; Türkçe/özel karakterler korunur.",
                        output,
                    )
                except ValueError as exc:
                    print(f"{RED}[!] Geçersiz kaydırma değeri: lütfen tam sayı girin ({exc}).{RESET}")
                except (KeyboardInterrupt, EOFError):
                    print(f"\n{YELLOW}[!] İşlem iptal edildi.{RESET}")
                _pause()
                break

            if choice == "11":
                try:
                    user_text = ask_non_empty("Şifreli metin: ")
                    print(
                        f"\n{YELLOW}[Açıklama]{RESET} Caesar şifresi yalnızca 25 anlamlı kaydırmaya sahiptir; "
                        "tüm çıktılar aşağıda listelenir."
                    )
                    for shift_val, candidate in caesar_bruteforce(user_text):
                        print(f"  {CYAN}shift={shift_val:2d}{RESET} : {candidate}")
                except (KeyboardInterrupt, EOFError):
                    print(f"\n{YELLOW}[!] İşlem iptal edildi.{RESET}")
                _pause()
                break

            if choice == "14":
                try:
                    print(f"\n  {CYAN}1{RESET} - Tek Bayt XOR Brute Force (0-255, İngilizce puanlama)")
                    print(f"  {CYAN}2{RESET} - Anahtarlı XOR (tekrarlayan anahtar)")
                    sub = ask_non_empty("Alt seçenek (1/2): ")
                    if sub not in ("1", "2"):
                        print(f"{RED}[!] Geçersiz alt seçenek.{RESET}")
                    else:
                        fmt = ask_non_empty("Girdi biçimi (hex / text): ").lower()
                        raw_input = ask_non_empty("Veri: ")
                        if fmt == "hex":
                            data_bytes = bytes.fromhex("".join(raw_input.split()))
                        elif fmt == "text":
                            data_bytes = raw_input.encode("utf-8")
                        else:
                            raise ValueError("Girdi biçimi yalnızca 'hex' veya 'text' olmalıdır.")

                        if sub == "1":
                            top_raw = input("Kaç sonuç gösterilsin? (varsayılan 5): ").strip()
                            top_n = int(top_raw) if top_raw else 5
                            results = xor_single_byte_bruteforce(data_bytes, top_n=top_n)
                            print(
                                f"\n{YELLOW}[Açıklama]{RESET} Tek bayt XOR için 0-255 arası tüm anahtarlar "
                                "denenir ve yazdırılabilir ASCII + İngilizce frekansına göre sıralanır."
                            )
                            for key_val, score, preview in results:
                                print(f"  {CYAN}key=0x{key_val:02x} ({key_val:3d}){RESET} | puan={score:6.2f} | {preview}")
                        else:
                            key_fmt = ask_non_empty("Anahtar biçimi (hex / text): ").lower()
                            key_raw = ask_non_empty("Anahtar: ")
                            if key_fmt == "hex":
                                key_bytes = bytes.fromhex("".join(key_raw.split()))
                            elif key_fmt == "text":
                                key_bytes = key_raw.encode("utf-8")
                            else:
                                raise ValueError("Anahtar biçimi yalnızca 'hex' veya 'text' olmalıdır.")
                            out_bytes = xor_bytes(data_bytes, key_bytes)
                            _print_result(
                                "XOR Çıktısı",
                                "XOR simetrik bir işlemdir; aynı anahtarla tekrar uygulanırsa orijinal veri elde edilir.",
                                f"Hex  : {out_bytes.hex()}\nASCII: {_safe_ascii_preview(out_bytes)}",
                            )
                except ValueError as exc:
                    print(f"{RED}[!] Geçersiz XOR girdisi: {exc}{RESET}")
                except (KeyboardInterrupt, EOFError):
                    print(f"\n{YELLOW}[!] İşlem iptal edildi.{RESET}")
                _pause()
                break

            if choice == "15":
                try:
                    token = ask_non_empty("JWT token: ")
                    info = decode_jwt(token)
                    print(
                        f"\n{YELLOW}[Açıklama]{RESET} JWT yalnızca Base64URL çözülerek incelenir; "
                        "imza doğrulaması YAPILMAZ (alg='none' veya zayıf imza riskine dikkat!)."
                    )
                    print(f"{GREEN}[JWT Özeti]{RESET}")
                    print(f"  {CYAN}alg              {RESET}: {info['alg']}")
                    print(f"  {CYAN}sub              {RESET}: {info['sub']}")
                    print(f"  {CYAN}iat              {RESET}: {_format_jwt_ts(info['iat'])}")
                    print(f"  {CYAN}exp              {RESET}: {_format_jwt_ts(info['exp'])}")
                    print(f"  {CYAN}İmza Bölümü      {RESET}: {'Var' if info['signature_present'] else 'Yok (DİKKAT!)'}")
                    print(f"\n{GREEN}[Header]{RESET}\n{json.dumps(info['header'], indent=2, ensure_ascii=False)}")
                    print(f"\n{GREEN}[Payload]{RESET}\n{json.dumps(info['payload'], indent=2, ensure_ascii=False)}")
                except ValueError as exc:
                    print(f"{RED}[!] Geçersiz JWT: {exc}{RESET}")
                except (KeyboardInterrupt, EOFError):
                    print(f"\n{YELLOW}[!] İşlem iptal edildi.{RESET}")
                _pause()
                break

            if choice == "16":
                try:
                    print(f"\n  {CYAN}1{RESET} - Morse Encode (Metin -> Morse)")
                    print(f"  {CYAN}2{RESET} - Morse Decode (Morse -> Metin)")
                    print(f"  {CYAN}3{RESET} - HTML Entity Encode")
                    print(f"  {CYAN}4{RESET} - HTML Entity Decode")
                    sub = ask_non_empty("Alt seçenek (1-4): ")
                    sub_ops = {
                        "1": ("Morse Encode", "A-Z, 0-9 ve temel noktalama desteklenir; kelimeler ' / ' ile ayrılır.", morse_encode),
                        "2": ("Morse Decode", "Harfler boşlukla, kelimeler '/' veya 2+ boşlukla ayrılmalıdır.", morse_decode),
                        "3": ("HTML Encode", "XSS ve şablon kaçışlarında özel HTML karakterleri entity biçimine çevrilir.", html_encode),
                        "4": ("HTML Decode", "&lt;, &gt;, &amp;, &#x...; gibi HTML entity dizileri çözülür.", html_decode),
                    }
                    if sub not in sub_ops:
                        print(f"{RED}[!] Geçersiz alt seçenek.{RESET}")
                    else:
                        title, note, func = sub_ops[sub]
                        user_text = ask_non_empty("Girdi: ")
                        _print_result(title, note, func(user_text))
                except ValueError as exc:
                    print(f"{RED}[!] Geçersiz girdi: {exc}{RESET}")
                except (KeyboardInterrupt, EOFError):
                    print(f"\n{YELLOW}[!] İşlem iptal edildi.{RESET}")
                _pause()
                break

            print(f"{RED}[!] Geçersiz ID{RESET}")
