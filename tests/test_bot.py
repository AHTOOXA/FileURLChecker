import asyncio
from unittest.mock import AsyncMock, MagicMock

import pytest

import bot as app


def test_missing_settings(monkeypatch, tmp_path):
    """Проверяет отсутствие файла настроек и токена.

    :param monkeypatch: Подменяет настройки, методы и внешние вызовы на время
        теста.
    :type monkeypatch: pytest.MonkeyPatch
    :param tmp_path: Изолированная временная папка теста.
    :type tmp_path: pathlib.Path
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    with pytest.raises(ValueError, match="настроек"):
        asyncio.run(app.main(str(tmp_path / "missing.env")))
    monkeypatch.delenv("BOT_TOKEN", raising=False)
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ValueError, match="BOT_TOKEN"):
        asyncio.run(app.main())


def test_custom_paths(monkeypatch, tmp_path):
    """Проверяет чтение настроек и передачу выбранной папки загрузок.

    :param monkeypatch: Подменяет настройки, методы и внешние вызовы на время
        теста.
    :type monkeypatch: pytest.MonkeyPatch
    :param tmp_path: Изолированная временная папка теста.
    :type tmp_path: pathlib.Path
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    config = tmp_path / "settings.env"
    config.write_text("BOT_TOKEN=123:offline\n", encoding="utf-8")
    monkeypatch.delenv("BOT_TOKEN", raising=False)
    folder = tmp_path / "downloads"
    folder.mkdir()
    dispatcher = MagicMock()
    dispatcher.start_polling = AsyncMock()
    client = AsyncMock()
    client.__aenter__.return_value = client
    monkeypatch.setattr(app, "Dispatcher", lambda **kw: dispatcher)
    monkeypatch.setattr(app, "Bot", lambda *a, **kw: client)
    asyncio.run(app.main(str(config), str(folder)))
    dispatcher.start_polling.assert_awaited_once_with(
        client, reports={}, temp_dir=str(folder))
    client.__aexit__.assert_awaited_once()
    with pytest.raises(ValueError, match="Папка"):
        asyncio.run(app.main(str(config), str(tmp_path / "missing")))


def test_polling_error_closes_session(monkeypatch):
    """Проверяет закрытие сессии после сбоя polling.

    :param monkeypatch: Подменяет настройки, методы и внешние вызовы на время
        теста.
    :type monkeypatch: pytest.MonkeyPatch
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    monkeypatch.setenv("BOT_TOKEN", "123:offline")
    dispatcher = MagicMock()
    dispatcher.start_polling = AsyncMock(side_effect=OSError())
    client = AsyncMock()
    client.__aenter__.return_value = client
    monkeypatch.setattr(app, "Dispatcher", lambda **kw: dispatcher)
    monkeypatch.setattr(app, "Bot", lambda *a, **kw: client)
    with pytest.raises(OSError):
        asyncio.run(app.main())
    client.__aexit__.assert_awaited_once()


def test_console_entry(tmp_path):
    """Проверяет справку и код завершения при ошибке запуска.

    :param tmp_path: Изолированная временная папка теста.
    :type tmp_path: pathlib.Path
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    import subprocess
    import sys
    from pathlib import Path

    script = Path(app.__file__).resolve()
    help_result = subprocess.run([sys.executable, str(script), "--help"],
                                 capture_output=True, text=True, cwd=tmp_path)
    assert help_result.returncode == 0
    assert "--env-file" in help_result.stdout
    result = subprocess.run(
        [sys.executable, str(script), "--env-file", "missing.env"],
        capture_output=True, text=True, cwd=tmp_path)
    assert result.returncode == 1
    assert "Traceback" not in result.stderr
