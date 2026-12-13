import hashlib
import unicodedata
from pathlib import Path

MAX_FILE_SIZE = 10 * 1024 * 1024
SUPPORTED = ("pdf", "png", "jpg", "jpeg", "zip", "exe", "txt")
BLOCK_SIZE = 64 * 1024


def valid_name(name: str | None) -> bool:
    """Проверяет имя name. Возвращает True для допустимого имени.

    :param name: Исходное имя документа из Telegram.
    :type name: str | None
    :returns: True, если имя непустое, без путей и скрытых символов.
    :rtype: bool
    """
    if not isinstance(name, str) or not name or len(name) > 255:
        return False
    if name != name.strip() or "" in name.split("."):
        return False
    for char in name:
        if char in '/\\:*?"<>|' or unicodedata.category(char).startswith("C"):
            return False
    return True


def extension(name: str) -> str:
    """По имени name возвращает последнее расширение или пустую строку.

    :param name: Имя файла.
    :type name: str
    :returns: Последнее расширение в нижнем регистре или пустая строка.
    :rtype: str
    """
    if "." not in name:
        return ""
    return name.rsplit(".", 1)[1].lower()


def check_size(size: int | None) -> None:
    """Проверяет допустимость размера файла.

    :param size: Заявленный размер в байтах.
    :type size: int | None
    :returns: Размер от 1 байта до MAX_FILE_SIZE включительно принят.
    :rtype: None
    :raises ValueError: Если размер неизвестен, некорректен или вне лимита.
    """
    if type(size) is not int or size < 0:
        raise ValueError("Некорректный размер файла.")
    if size == 0:
        raise ValueError("Файл пуст.")
    if size > MAX_FILE_SIZE:
        raise ValueError(
            f"Файл превышает лимит {MAX_FILE_SIZE // (1024 ** 2)} МиБ.")


def inspect_metadata(name: str | None, size: int | None) -> dict:
    """Проверяет имя, размер и расширение документа.

    :param name: Имя документа.
    :type name: str | None
    :param size: Размер документа в байтах.
    :type size: int | None
    :returns: Поля name, size, extension; status="ok"; signals — коды
        признаков.
    :rtype: dict
    :raises ValueError: Если имя, расширение или размер не допускаются.
    """
    signals = []
    ext = ""
    if valid_name(name):
        ext = extension(name)
        if ext not in SUPPORTED:
            raise ValueError("Формат файла не поддерживается.")
        if ext == "exe":
            signals.append("executable")
        for part in name.split(".")[1:-1]:
            if part.lower() in SUPPORTED:
                signals.append("double_extension")
                break
    else:
        raise ValueError("Некорректное имя файла.")
    check_size(size)
    return {
        "name": name, "size": size, "extension": ext,
        "status": "ok", "signals": signals,
    }


def sha256_file(path: Path) -> str:
    """Читает path блоками и возвращает SHA-256, передавая ошибки чтения.

    :param path: Путь к локальному файлу.
    :type path: pathlib.Path
    :returns: SHA-256: 64 шестнадцатеричных символа.
    :rtype: str
    :raises OSError: Если файл нельзя открыть или прочитать.
    """
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while True:
            block = stream.read(BLOCK_SIZE)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()
