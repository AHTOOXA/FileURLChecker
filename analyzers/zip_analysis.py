import logging
import stat
import unicodedata
import zipfile
from pathlib import Path

logger = logging.getLogger(__name__)
MAX_ARCHIVE_SIZE = 10 * 1024 * 1024
MAX_FILES = 1000
MAX_FILE_SIZE = 50 * 1024 * 1024
MAX_TOTAL_SIZE = 100 * 1024 * 1024
MAX_RATIO = 100
EXECUTABLES = {
    "exe", "dll", "com", "scr", "msi", "bat", "cmd", "ps1", "vbs", "js",
    "jar", "sh", "py",
}
ARCHIVES = {"zip", "rar", "7z", "gz", "bz2", "xz", "tar"}
LABELS = {
    "unsafe_path": "Небезопасный путь",
    "executable": "Исполняемый файл или сценарий",
    "nested_archive": "Вложенный архив",
    "symlink": "Символическая ссылка",
    "encrypted": "Зашифрованная запись",
    "large_file": "Большой заявленный размер записи",
    "high_ratio": "Высокая степень сжатия",
    "duplicate": "Повторяющийся путь",
    "many_files": "Слишком много записей",
    "large_total": "Большой суммарный размер",
    "hidden_name": "Скрытые управляющие символы в имени",
    "directory_data": "Данные в записи каталога",
}


def unsafe_path(name: str) -> bool:
    """Проверяет путь name внутри ZIP. Возвращает True для опасного пути.

    :param name: Имя записи в архиве.
    :type name: str
    :returns: True для абсолютного пути, выхода через .. или иных опасных имён.
    :rtype: bool
    """
    if not name or "\0" in name:
        return True
    name = name.replace("\\", "/")
    if name.startswith("/"):
        return True
    for part in name.split("/"):
        if part.strip() == ".." or ":" in part:
            return True
    return False


def inspect_entry(info: zipfile.ZipInfo) -> list[str]:
    """По записи info возвращает список кодов подозрительных признаков.

    :param info: Запись центрального каталога ZIP.
    :type info: zipfile.ZipInfo
    :returns: Коды признаков: пути, типы, шифрование, размеры и степень сжатия.
    :rtype: list[str]
    """
    issues = []
    name = info.orig_filename
    if unsafe_path(name):
        issues.append("unsafe_path")
    for char in name:
        if unicodedata.category(char).startswith("C"):
            issues.append("hidden_name")
            break
    if stat.S_ISLNK(info.external_attr >> 16):
        issues.append("symlink")
    if info.flag_bits & 1:
        issues.append("encrypted")
    if info.is_dir():
        if info.file_size:
            issues.append("directory_data")
        return issues
    suffix = name.replace("\\", "/").rsplit("/", 1)[-1]
    extension = suffix.rstrip(" .").rsplit(".", 1)[-1].lower()
    if extension in EXECUTABLES:
        issues.append("executable")
    if extension in ARCHIVES:
        issues.append("nested_archive")
    if info.file_size > MAX_FILE_SIZE:
        issues.append("large_file")
    if info.file_size > MAX_RATIO * info.compress_size:
        issues.append("high_ratio")
    return issues


def analyze_zip(path: Path) -> dict:
    """Анализирует центральный каталог ZIP без распаковки.

    :param path: Путь к ZIP; содержимое не извлекается и не исполняется.
    :type path: pathlib.Path
    :returns: status="ok"; signals — коды; details — пояснения; file_count —
        число
        записей; total_size и compressed_size — байты; issues — счётчики
        признаков из LABELS. Размеры взяты из каталога, CRC не проверяется.
    :rtype: dict
    :raises ValueError: Если архив повреждён, недоступен или превышает лимит.
    """
    result = {
        "status": "ok", "signals": [], "details": [],
        "file_count": 0, "total_size": 0, "compressed_size": 0, "issues": {},
    }
    logger.info("Начало проверки структуры ZIP")
    try:
        if path.stat().st_size > MAX_ARCHIVE_SIZE:
            raise ValueError("Архив превышает лимит анализа.")
        with zipfile.ZipFile(path) as archive:
            entries = archive.infolist()
            counts = {}
            seen = set()
            total_size = 0
            compressed_size = 0
            for info in entries:
                if info.header_offset < 0:
                    raise zipfile.BadZipFile("Invalid offset")
                archive.fp.seek(info.header_offset)
                header = archive.fp.read(30)
                if len(header) != 30 or header[:4] != b"PK\x03\x04":
                    raise zipfile.BadZipFile("Invalid local header")
                name_size = int.from_bytes(header[26:28], "little")
                extra_size = int.from_bytes(header[28:30], "little")
                data_start = info.header_offset + 30 + name_size + extra_size
                if data_start + info.compress_size > archive.start_dir:
                    raise zipfile.BadZipFile("Data crosses central directory")
                method = int.from_bytes(header[8:10], "little")
                if method != info.compress_type:
                    raise zipfile.BadZipFile("Inconsistent compression method")
                total_size += info.file_size
                compressed_size += info.compress_size
                issues = inspect_entry(info)
                name = info.filename.replace("\\", "/").casefold()
                if name in seen:
                    issues.append("duplicate")
                seen.add(name)
                for issue in issues:
                    counts[issue] = counts.get(issue, 0) + 1
            if len(entries) > MAX_FILES:
                counts["many_files"] = 1
            if total_size > MAX_TOTAL_SIZE:
                counts["large_total"] = 1
            if total_size > MAX_RATIO * compressed_size:
                counts["high_ratio"] = max(1, counts.get("high_ratio", 0))
            result["file_count"] = len(entries)
            result["total_size"] = total_size
            result["compressed_size"] = compressed_size
            result["issues"] = counts
    except (OSError, zipfile.BadZipFile, zipfile.LargeZipFile,
            UnicodeError, ValueError) as exc:
        raise ValueError(
            "Архив повреждён, недоступен или превышает лимит.") from exc
    if result["issues"]:
        result["signals"].append("archive_suspicious")
    findings = []
    for issue, count in result["issues"].items():
        findings.append(f"{LABELS[issue]}: {count}")
    explanation = "; ".join(
        findings) or "Необычных признаков в каталоге не найдено"
    result["details"] = [
        f"Записей: {result['file_count']}; "
        f"заявлено без сжатия: {result['total_size']} байт",
        explanation,
        "Изучен только каталог. Содержимое и CRC не проверялись.",
    ]
    logger.info("Проверка структуры ZIP завершена")
    return result
