import stat
import zipfile

import pytest
from unittest.mock import patch

from analyzers import zip_analysis as analyzer


def test_paths():
    """Проверяет обычные пути и опасные пути внутри ZIP."""
    for name in ("notes.txt", "folder/file.txt", "folder/", "a..b.txt"):
        assert not analyzer.unsafe_path(name), name
    for name in ("", "../secret", "a/../secret", "/root", "C:\\file",
                 "\\\\server\\file", "a\\..\\file", "file:stream", "a\0.txt"):
        assert analyzer.unsafe_path(name), name


def test_entries():
    """Проверяет типы записей, размеры и степень сжатия."""
    for name, issue in [("run.EXE", "executable"), ("a.ps1", "executable"),
                        ("nested.zip", "nested_archive"),
                        ("../a.txt", "unsafe_path")]:
        assert issue in analyzer.inspect_entry(zipfile.ZipInfo(name))
    assert analyzer.inspect_entry(zipfile.ZipInfo("notes.txt")) == []
    hidden = zipfile.ZipInfo("photo‮exe.txt")
    assert "hidden_name" in analyzer.inspect_entry(hidden)
    directory = zipfile.ZipInfo("folder/")
    directory.file_size = 1
    assert "directory_data" in analyzer.inspect_entry(directory)
    info = zipfile.ZipInfo("link")
    info.external_attr = (stat.S_IFLNK | 0o777) << 16
    info.flag_bits = 1
    assert set(analyzer.inspect_entry(info)) == {"symlink", "encrypted"}

    info = zipfile.ZipInfo("data.txt")
    info.file_size, info.compress_size = (
        analyzer.MAX_FILE_SIZE, analyzer.MAX_FILE_SIZE
    )
    assert "large_file" not in analyzer.inspect_entry(info)
    info.file_size += 1
    assert "large_file" in analyzer.inspect_entry(info)
    info.file_size, info.compress_size = 100, 1
    assert "high_ratio" not in analyzer.inspect_entry(info)
    info.file_size += 1
    assert "high_ratio" in analyzer.inspect_entry(info)
    info.compress_size = 0
    assert "high_ratio" in analyzer.inspect_entry(info)


def test_normal_zip(tmp_path):
    """Проверяет обычный и пустой ZIP без распаковки."""
    path = tmp_path / "input.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("folder/", b"")
        archive.writestr("folder/notes.txt", b"hello")
    with (
        patch.object(
            zipfile.ZipFile, "open", side_effect=AssertionError("read")
        ),
        patch.object(
            zipfile.ZipFile, "extractall",
            side_effect=AssertionError("extract"),
        ),
    ):
        result = analyzer.analyze_zip(path)
    assert result["status"] == "ok" and result["signals"] == []
    assert result["file_count"] == 2 and result["total_size"] == 5
    assert result["issues"] == {}
    assert len(list(tmp_path.iterdir())) == 1

    path = tmp_path / "empty.zip"
    with zipfile.ZipFile(path, "w"):
        pass
    result = analyzer.analyze_zip(path)
    assert result["status"] == "ok" and result["file_count"] == 0
    assert result["signals"] == []


def test_suspicious_zip(tmp_path):
    """Проверяет опасные записи и сильное сжатие."""
    path = tmp_path / "input.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("../run.exe", b"test")
        archive.writestr("nested.zip", b"test")
        archive.writestr("NOTES.txt", b"test")
        archive.writestr("notes.TXT", b"test")
    result = analyzer.analyze_zip(path)
    assert result["status"] == "ok"
    assert result["signals"] == ["archive_suspicious"]
    for issue in ("unsafe_path", "executable", "nested_archive", "duplicate"):
        assert result["issues"][issue] == 1

    path = tmp_path / "input.zip"
    with zipfile.ZipFile(
        path, "w", compression=zipfile.ZIP_DEFLATED
    ) as archive:
        archive.writestr("repeat.txt", b"a" * 100000)
    result = analyzer.analyze_zip(path)
    assert result["issues"]["high_ratio"] == 1
    assert result["signals"] == ["archive_suspicious"]


def test_archive_limits(tmp_path, monkeypatch):
    """Проверяет границы количества, размера и лимит архива."""
    path = tmp_path / "input.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("a.txt", b"a")
        archive.writestr("b.txt", b"b")
    monkeypatch.setattr(analyzer, "MAX_FILES", 2)
    monkeypatch.setattr(analyzer, "MAX_TOTAL_SIZE", 2)
    assert analyzer.analyze_zip(path)["signals"] == []
    monkeypatch.setattr(analyzer, "MAX_FILES", 1)
    monkeypatch.setattr(analyzer, "MAX_TOTAL_SIZE", 1)
    result = analyzer.analyze_zip(path)
    assert set(result["issues"]) == {"many_files", "large_total"}
    monkeypatch.setattr(analyzer, "MAX_ARCHIVE_SIZE", 1)
    with pytest.raises(ValueError):
        analyzer.analyze_zip(path)


def test_damaged_zip(tmp_path):
    """Отклоняет повреждённые ZIP и неверные заголовки."""
    path = tmp_path / "input.zip"
    for content in (b"", b"not a zip", b"PK\x03\x04" + b"\0" * 20):
        path.write_bytes(content)
        with pytest.raises(ValueError):
            analyzer.analyze_zip(path)
    with pytest.raises(ValueError):
        analyzer.analyze_zip(tmp_path / "missing")

    path = tmp_path / "input.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("a.txt", b"hello")
    original = path.read_bytes()
    directory = original.index(b"PK\x01\x02")
    for field in (20, 42):
        data = bytearray(original)
        start = directory + field
        data[start:start + 4] = (len(data) * 2).to_bytes(4, "little")
        path.write_bytes(data)
        with pytest.raises(ValueError):
            analyzer.analyze_zip(path)

    path = tmp_path / "input.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("a.txt", b"hello")
    original = path.read_bytes()
    for offset, value in [(0, b"NOPE"), (26, b"\xff\xff"),
                          (28, b"\xff\xff"), (8, b"\xff\xff")]:
        data = bytearray(original)
        data[offset:offset + len(value)] = value
        path.write_bytes(data)
        with pytest.raises(ValueError):
            analyzer.analyze_zip(path)
