import hashlib
import logging
import unicodedata
from pathlib import Path

logger = logging.getLogger(__name__)
MAX_FILE_SIZE = 10 * 1024 * 1024
SUPPORTED = ("pdf", "png", "jpg", "jpeg", "zip", "exe", "txt")
BLOCK_SIZE = 64 * 1024


def valid_name(name: str | None) -> bool:
    """Проверяет имя name. Возвращает True для допустимого имени."""
    if not isinstance(name, str) or not name or len(name) > 255:
        return False
    if name != name.strip() or "" in name.split("."):
        return False
    for char in name:
        if char in '/\\:*?"<>|' or unicodedata.category(char).startswith("C"):
            return False
    return True


def extension(name: str) -> str:
    """По имени name возвращает последнее расширение или пустую строку."""
    if "." not in name:
        return ""
    return name.rsplit(".", 1)[1].lower()


def size_error(size: int | None) -> str | None:
    """Проверяет size в байтах. Возвращает причину отказа или None."""
    if type(size) is not int or size < 0:
        return "Некорректный размер файла."
    if size == 0:
        return "Файл пуст."
    if size > MAX_FILE_SIZE:
        return f"Файл превышает лимит {MAX_FILE_SIZE // (1024 ** 2)} МиБ."
    return None


def inspect_metadata(name: str | None, size: int | None) -> dict:
    """По name и size возвращает метаданные, статус, ошибки и признаки."""
    errors = []
    signals = []
    ext = ""
    if valid_name(name):
        ext = extension(name)
        if ext not in SUPPORTED:
            errors.append("Формат файла не поддерживается.")
        if ext == "exe":
            signals.append("executable")
        for part in name.split(".")[1:-1]:
            if part.lower() in SUPPORTED:
                signals.append("double_extension")
                break
    else:
        errors.append("Некорректное имя файла.")
    error = size_error(size)
    if error:
        errors.append(error)
    if errors:
        logger.info("Отклонены метаданные документа")
    return {
        "name": name, "size": size, "extension": ext,
        "status": "error" if errors else "ok",
        "signals": signals, "errors": errors,
    }


def sha256_file(path: Path) -> str:
    """Читает path блоками и возвращает SHA-256, передавая ошибки чтения."""
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while True:
            block = stream.read(BLOCK_SIZE)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()
