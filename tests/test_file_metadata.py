import hashlib

import pytest

from analyzers.file_metadata import (
    BLOCK_SIZE, MAX_FILE_SIZE, extension, inspect_metadata, sha256_file,
    size_error, valid_name,
)


def test_file_name():
    assert valid_name("Отчёт за май.PDF")
    for name in (None, "", "../a.txt", "a\\b.txt",
                 ".txt", "x\u202e.exe", "x" * 256):
        assert not valid_name(name), name
        assert inspect_metadata(name, 10)["status"] == "error"


def test_file_size():
    assert size_error(1) is None
    assert size_error(MAX_FILE_SIZE) is None
    for size in (None, -1, 0, True, MAX_FILE_SIZE + 1):
        assert size_error(size), size


def test_extension():
    assert extension("a.JPEG") == "jpeg"
    assert extension("README") == ""
    assert inspect_metadata("a.PDF", 10)["status"] == "ok"
    assert inspect_metadata("a.bin", 10)["errors"]


def test_double_extension():
    result = inspect_metadata("doc.pdf.exe", 10)
    assert result["status"] == "ok"
    assert set(result["signals"]) == {"executable", "double_extension"}
    assert inspect_metadata("v1.2.pdf", 10)["signals"] == []


def test_hash(tmp_path):
    data = b"abc" * BLOCK_SIZE
    path = tmp_path / "input"
    path.write_bytes(data)
    assert sha256_file(path) == hashlib.sha256(data).hexdigest()


def test_unreadable_file(tmp_path):
    with pytest.raises(OSError):
        sha256_file(tmp_path / "missing")
