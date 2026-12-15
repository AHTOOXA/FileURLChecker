import hashlib

import pytest

from analyzers.file_metadata import (
    BLOCK_SIZE, MAX_FILE_SIZE, extension, inspect_metadata, sha256_file,
    check_size, valid_name,
)


def test_metadata():
    """Проверяет имена, расширения и признаки маскировки."""
    assert valid_name("Отчёт за май.PDF")
    for name in (None, "", "../a.txt", "a\\b.txt",
                 ".txt", "x\u202e.exe", "x" * 256):
        assert not valid_name(name), name
        with pytest.raises(ValueError):
            inspect_metadata(name, 10)

    assert extension("a.JPEG") == "jpeg"
    assert extension("README") == ""
    assert inspect_metadata("a.PDF", 10)["status"] == "ok"
    with pytest.raises(ValueError):
        inspect_metadata("a.bin", 10)

    result = inspect_metadata("doc.pdf.exe", 10)
    assert result["status"] == "ok"
    assert set(result["signals"]) == {"executable", "double_extension"}
    assert inspect_metadata("v1.2.pdf", 10)["signals"] == []


def test_file_size():
    """Проверяет границы размера и неверные типы данных."""
    assert check_size(1) is None
    assert check_size(MAX_FILE_SIZE) is None
    for size in (None, -1, 0, True, MAX_FILE_SIZE + 1):
        with pytest.raises(ValueError):
            check_size(size)


def test_hash(tmp_path):
    """Проверяет SHA-256 и ошибку чтения файла."""
    data = b"abc" * BLOCK_SIZE
    path = tmp_path / "input"
    path.write_bytes(data)
    assert sha256_file(path) == hashlib.sha256(data).hexdigest()

    with pytest.raises(OSError):
        sha256_file(tmp_path / "missing")
