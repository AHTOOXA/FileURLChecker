import asyncio
from unittest.mock import AsyncMock, MagicMock

import pytest

import bot as app


def test_settings(monkeypatch, tmp_path):
    """Проверяет настройки, произвольные пути и ошибки запуска."""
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

    with pytest.raises(ValueError, match="настроек"):
        asyncio.run(app.main(str(tmp_path / "missing.env")))
    monkeypatch.delenv("BOT_TOKEN", raising=False)
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ValueError, match="BOT_TOKEN"):
        asyncio.run(app.main())


def test_polling_error_closes_session(monkeypatch):
    """Проверяет закрытие сессии после сбоя polling."""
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
    """Проверяет справку и код завершения при ошибке запуска."""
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
