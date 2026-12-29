import codecs
from pathlib import Path

BLOCK_SIZE = 64 * 1024
SIGNATURES = {
    "PDF": (b"%PDF-",),
    "PNG": (b"\x89PNG\r\n\x1a\n",),
    "JPEG": (b"\xff\xd8\xff",),
    "ZIP": (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"),
}
EXTENSIONS = {
    "PDF": ("pdf",), "PNG": ("png",), "JPEG": ("jpg", "jpeg"),
    "ZIP": ("zip",), "PE": ("exe",), "TXT": ("txt",),
}

# начало заимствованного кода


def is_pe(path: Path) -> bool:
    """По пути path проверяет заголовки. Возвращает True для структуры PE.

    :param path: Путь к файлу.
    :type path: pathlib.Path
    :returns: True при согласованных заголовках PE; это не проверка
        безопасности.
    :rtype: bool
    :raises OSError: Если файл недоступен для чтения.
    """
    with path.open("rb") as stream:
        dos = stream.read(64)
        if len(dos) < 64 or dos[:2] != b"MZ":
            return False
        offset = int.from_bytes(dos[60:64], "little")
        stream.seek(0, 2)
        size = stream.tell()
        if offset < 64 or offset + 24 > size:
            return False
        stream.seek(offset)
        header = stream.read(24)
        if header[:4] != b"PE\0\0":
            return False
        sections = int.from_bytes(header[6:8], "little")
        optional_size = int.from_bytes(header[20:22], "little")
        flags = int.from_bytes(header[22:24], "little")
        if not 1 <= sections <= 96 or not flags & 2:
            return False
        end = offset + 24 + optional_size + sections * 40
        if end > size:
            return False
        magic = stream.read(2)
        if magic == b"\x0b\x01":
            minimum = 96
        elif magic == b"\x0b\x02":
            minimum = 112
        else:
            return False
        return optional_size >= minimum


def is_text(path: Path) -> bool:
    """Читает path блоками. Возвращает True для непустого UTF-8 текста.

    :param path: Путь к файлу.
    :type path: pathlib.Path
    :returns: True для непустого UTF-8 текста без управляющих символов.
    :rtype: bool
    :raises OSError: Если файл недоступен для чтения.
    """
    decoder = codecs.getincrementaldecoder("utf-8-sig")()
    found = False
    try:
        with path.open("rb") as stream:
            while True:
                block = stream.read(BLOCK_SIZE)
                text = decoder.decode(block, final=not block)
                for char in text:
                    if not char.isprintable() and char not in "\r\n\t":
                        return False
                    found = True
                if not block:
                    break
    except UnicodeError:
        return False
    return found

# конец заимствованного кода


def detect_format(path: Path) -> str | None:
    """По содержимому path возвращает название формата или None.

    :param path: Путь к файлу.
    :type path: pathlib.Path
    :returns: PDF, PNG, JPEG, ZIP, PE, TXT или None для неизвестного формата.
    :rtype: str | None
    :raises OSError: Если файл недоступен для чтения.
    """
    with path.open("rb") as stream:
        head = stream.read(16)
    if head.startswith(b"MZ"):
        if is_pe(path):
            return "PE"
        return None
    for name, prefixes in SIGNATURES.items():
        for prefix in prefixes:
            if head.startswith(prefix):
                return name
    if is_text(path):
        return "TXT"
    return None


def analyze_signature(path: Path, extension: str) -> dict:
    """По path и extension возвращает формат, совпадение, признаки и статус.

    :param path: Путь к файлу.
    :type path: pathlib.Path
    :param extension: Ожидаемое расширение, регистр и начальная точка не важны.
    :type extension: str
    :returns: status — ok/unavailable; signals — коды; detected_type — формат;
        matches_extension — bool или None; details — пояснения.
    :rtype: dict
    :raises ValueError: Если расширение не поддерживается.
    :raises OSError: Если файл недоступен для чтения.
    """
    result = {
        "status": "unavailable", "signals": [], "detected_type": None,
        "matches_extension": None, "details": [],
    }
    extension = extension.lower().lstrip(".")
    allowed = []
    for extensions in EXTENSIONS.values():
        allowed.extend(extensions)
    if extension not in allowed:
        raise ValueError("Расширение не поддерживается.")
    detected = detect_format(path)
    if detected is None:
        result["details"].append("Формат по содержимому не определён.")
        return result
    result["status"] = "ok"
    result["detected_type"] = detected
    result["matches_extension"] = extension in EXTENSIONS[detected]
    if not result["matches_extension"]:
        result["signals"].append("signature_mismatch")
    if detected == "PE":
        result["signals"].append("executable")
    return result
