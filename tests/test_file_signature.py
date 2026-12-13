import pytest

from analyzers.file_signature import (
    BLOCK_SIZE, SIGNATURES, analyze_signature, detect_format, is_pe, is_text,
)


def pe_data():
    """Создаёт минимальный набор согласованных заголовков PE для теста.

    :returns: Тестовые заголовки; исполняемого кода в данных нет.
    :rtype: bytearray
    """
    data = bytearray(224)
    data[:2] = b"MZ"
    data[60:64] = (64).to_bytes(4, "little")
    data[64:68] = b"PE\0\0"
    data[68:70] = (0x14c).to_bytes(2, "little")
    data[70:72] = (1).to_bytes(2, "little")
    data[84:86] = (96).to_bytes(2, "little")
    data[86:88] = (2).to_bytes(2, "little")
    data[88:90] = b"\x0b\x01"
    return data


def test_known_signatures(tmp_path):
    """Проверяет распознавание известных сигнатур.

    :param tmp_path: Изолированная временная папка теста.
    :type tmp_path: pathlib.Path
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    path = tmp_path / "input"
    for name, prefixes in SIGNATURES.items():
        for prefix in prefixes:
            path.write_bytes(prefix + b"\0" * 20)
            assert detect_format(path) == name


def test_extension_match(tmp_path):
    """Проверяет совпадение, маскировку и неверное расширение.

    :param tmp_path: Изолированная временная папка теста.
    :type tmp_path: pathlib.Path
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    path = tmp_path / "input"
    path.write_bytes(b"\xff\xd8\xff" + b"\0" * 20)
    for extension in ("jpg", "JPEG", ".jpeg"):
        result = analyze_signature(path, extension)
        assert result["status"] == "ok" and result["matches_extension"]
        assert result["signals"] == []
    result = analyze_signature(path, "pdf")
    assert result["signals"] == ["signature_mismatch"]
    assert result["matches_extension"] is False
    with pytest.raises(ValueError):
        analyze_signature(path, "bin")


def test_pe_headers(tmp_path):
    """Проверяет распознавание согласованных заголовков PE.

    :param tmp_path: Изолированная временная папка теста.
    :type tmp_path: pathlib.Path
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    path = tmp_path / "input"
    path.write_bytes(pe_data())
    assert is_pe(path) and detect_format(path) == "PE"
    result = analyze_signature(path, "exe")
    assert result["signals"] == ["executable"]
    assert analyze_signature(path, "pdf")["signals"] == [
        "signature_mismatch", "executable",
    ]


def test_invalid_pe(tmp_path):
    """Проверяет отказ для обрезанных и повреждённых заголовков PE.

    :param tmp_path: Изолированная временная папка теста.
    :type tmp_path: pathlib.Path
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    path = tmp_path / "input"
    samples = [b"MZ", b"MZ" + b"\0" * 100, pe_data()[:100]]
    for start, replacement in [(60, b"\xff" * 4), (64, b"NOPE"),
                               (70, b"\0\0"), (88, b"\0\0")]:
        data = pe_data()
        data[start:start + len(replacement)] = replacement
        samples.append(data)
    for data in samples:
        path.write_bytes(data)
        assert not is_pe(path)
        assert detect_format(path) is None


def test_text_blocks(tmp_path):
    """Проверяет UTF-8 на границе блока и отклонение двоичных данных.

    :param tmp_path: Изолированная временная папка теста.
    :type tmp_path: pathlib.Path
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    path = tmp_path / "input"
    path.write_bytes(b"a" * (BLOCK_SIZE - 1) + "Я\n".encode())
    assert is_text(path)
    assert analyze_signature(path, "txt")["detected_type"] == "TXT"
    for data in (b"", b"abc\0", b"abc\xff", b"abc\xd0"):
        path.write_bytes(data)
        assert not is_text(path)
        assert analyze_signature(path, "txt")["status"] == "unavailable"


def test_read_error(tmp_path):
    """Проверяет передачу ошибки чтения исключением.

    :param tmp_path: Изолированная временная папка теста.
    :type tmp_path: pathlib.Path
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    path = tmp_path / "missing"
    with pytest.raises(OSError):
        detect_format(path)
    with pytest.raises(OSError):
        analyze_signature(path, "pdf")
