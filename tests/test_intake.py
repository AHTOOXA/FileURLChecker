import asyncio
import hashlib
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiogram.types import Message
from aiogram.exceptions import (
    TelegramBadRequest, TelegramNetworkError,
)

from telegram_handlers import intake, output


def test_menu(message, callback):
    """Проверяет меню, повторное нажатие и сбой редактирования."""
    asyncio.run(intake.start_handler(message))
    message.answer.assert_awaited_once_with(
        intake.MENU_TEXT, reply_markup=intake.MENU)
    buttons = output.RESULT.inline_keyboard[0]
    assert [button.text for button in buttons] == ["Отчёт", "Новая проверка"]
    screen = callback.message
    for button in intake.MENU.inline_keyboard[0] + [intake.HOME, buttons[1]]:
        callback.data = button.callback_data
        asyncio.run(intake.choose(callback))
        assert screen.edit_text.await_args.args[0] == intake.PROMPTS.get(
            callback.data, intake.MENU_TEXT)
    callback.data = "url"
    for error in ("message is not modified", "message cannot be edited"):
        screen.answer.reset_mock()
        screen.edit_text.side_effect = TelegramBadRequest(
            method=None, message=error)
        asyncio.run(intake.choose(callback))
        if error == "message is not modified":
            screen.answer.assert_not_awaited()
        else:
            screen.answer.assert_awaited_once_with(
                intake.PROMPTS["url"], reply_markup=intake.BACK)
    callback.message = None
    callback.answer.reset_mock()
    asyncio.run(intake.choose(callback))
    callback.answer.assert_awaited_once()


def test_download_size(tmp_path):
    """Проверяет потоковую загрузку, лимит и отсутствие файла."""
    for blocks, written, success in (
        ([b"a", b"bc"], b"abc", True),
        ([b"a", b"bcd"], b"a", False),
        ([b"a"], b"a", False),
    ):
        async def stream(url):
            """Выдаёт тестовые блоки документа вместо сетевой загрузки."""
            for block in blocks:
                yield block

        bot = MagicMock()
        bot.get_file = AsyncMock(
            return_value=MagicMock(file_path="telegram-file"))
        bot.session.stream_content = stream
        path = tmp_path / "document"
        if success:
            assert asyncio.run(intake.download_file(
                bot, MagicMock(file_size=3), path)) is None
        else:
            with pytest.raises(ValueError):
                asyncio.run(intake.download_file(
                    bot, MagicMock(file_size=3), path))
        assert path.read_bytes() == written

    bot = MagicMock()
    bot.get_file = AsyncMock(return_value=MagicMock(file_path=None))
    with pytest.raises(ValueError):
        asyncio.run(intake.download_file(
            bot, MagicMock(file_size=1), tmp_path / "file"))


def test_file_result(message, monkeypatch, tmp_path):
    """Проверяет результат файла, репутацию и удаление загрузки."""
    async def download(bot, doc, path):
        """Записывает безвредные тестовые данные вместо скачивания."""
        path.write_bytes(b"abc")
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    monkeypatch.setattr(intake, "download_file", download)
    message.document.file_name, message.document.file_size = "a.zip", 3
    reports = {}
    asyncio.run(intake.document_handler(message, reports))
    brief = message.answer.await_args.args[0]
    assert "Подозрительно" in brief and "SHA-256" not in brief
    report = reports[1, 2, 3][1]
    assert hashlib.sha256(b"abc").hexdigest() in report
    assert "Структура ZIP: Не проверено" in report
    assert "TXT, не совпадает с расширением" in report
    assert list(tmp_path.iterdir()) == []

    check = MagicMock(return_value={"status": "ok",
                                    "signals": ["known_malicious"]})
    monkeypatch.setattr(intake, "check_virustotal", check)
    message.document.file_name, message.document.file_size = "a.txt", 3
    reports = {}
    asyncio.run(intake.document_handler(message, reports, str(tmp_path)))
    check.assert_called_once_with(hashlib.sha256(b"abc").hexdigest(), "file")
    assert "Обнаружены признаки угрозы" in reports[1, 2, 3][0]
    assert "Репутация файла (VirusTotal)" in reports[1, 2, 3][1]
    assert list(tmp_path.iterdir()) == []


def test_rejected_documents(message, tmp_path):
    """Отклоняет неверный ввод и обрабатывает сбой папки."""
    message.document.file_name, message.document.file_size = "a.bin", 1
    asyncio.run(intake.document_handler(message, {}))
    message.bot.get_file.assert_not_awaited()
    assert "не поддерживается" in message.answer.await_args.args[0]

    message.document = None
    asyncio.run(intake.document_handler(message, {}))
    assert "Пришлите файл" in message.answer.await_args.args[0]
    message.document = MagicMock(file_name="a.txt", file_size=1)
    asyncio.run(intake.document_handler(
        message, {}, str(tmp_path / "missing")))
    assert "Не удалось" in message.answer.await_args.args[0]
    message.bot.get_file.assert_not_awaited()


def test_download_failure(message, monkeypatch, tmp_path):
    """Проверяет ответ при сбое загрузки без раскрытия деталей."""
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    message.document.file_name, message.document.file_size = "a.pdf", 1
    message.bot.get_file.side_effect = OSError("private")
    asyncio.run(intake.document_handler(message, {}))
    reply = message.answer.await_args.args[0]
    assert "Не удалось скачать файл" in reply and "private" not in reply
    assert list(tmp_path.iterdir()) == []


def test_partial_file_checks(tmp_path, monkeypatch):
    """Сохраняет доступные проверки при сбое другой."""
    path = tmp_path / "a.txt"
    path.write_text("abc")
    monkeypatch.setattr("analyzers.reputation.request_json",
                        MagicMock(side_effect=ConnectionError()))
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test")
    checks = intake.file_checks(path, {"extension": "txt"})
    assert checks["sha256"]["status"] == "ok"
    assert checks["signature"]["status"] == "ok"
    assert checks["file_reputation"]["status"] == "unavailable"

    broken = MagicMock(side_effect=OSError())
    monkeypatch.setattr(
        "analyzers.file_signature.analyze_signature", broken, raising=False
    )
    checks = intake.file_checks(tmp_path / "missing", {"extension": "pdf"})
    assert checks["signature"]["status"] == "unavailable"
    assert checks["sha256"]["status"] == "unavailable"
    assert "zip" not in checks


def test_url_result(message, monkeypatch):
    """Проверяет результат URL, ошибки ввода и репутацию."""
    reports = {}
    message.text = "https://user:pass@example.org/path?secret=1"
    asyncio.run(intake.text_handler(message, reports))
    assert "example.org" in message.answer.await_args.args[0]
    assert "Недостаточно данных" in message.answer.await_args.args[0]
    assert "URLhaus" in reports[1, 2, 3][1]
    brief, details = reports[1, 2, 3]
    assert "secret" not in brief + details and "pass" not in brief + details
    message.text = "not a URL"
    asyncio.run(intake.text_handler(message, reports))
    assert message.answer.await_args.kwargs["reply_markup"] == intake.BACK

    checks = {
        "virustotal": {"status": "ok", "signals": ["known_malicious"]},
        "urlhaus": {"status": "ok", "signals": []},
    }
    request = MagicMock(return_value=checks)
    monkeypatch.setattr(intake, "check_reputation", request)
    message.text = "https://example.org"
    reports = {}
    asyncio.run(intake.text_handler(message, reports))
    request.assert_called_once_with("https://example.org/")
    brief, details = reports[1, 2, 3]
    assert "Обнаружены признаки угрозы" in brief
    assert "VirusTotal" in details and "URLhaus" in details


def test_handler_errors(message):
    """Проверяет ответ при сбое и недоступность Telegram."""
    event = MagicMock()
    event.exception = OSError("private")
    event.update.callback_query = None
    event.update.message = MagicMock(spec=Message)
    event.update.message.answer = AsyncMock()
    assert asyncio.run(intake.handle_error(event))
    reply = event.update.message.answer.await_args
    assert "private" not in reply.args[0]
    assert reply.kwargs["reply_markup"] == intake.BACK

    event = MagicMock()
    event.exception = OSError()
    event.update.callback_query.message = MagicMock(spec=Message)
    event.update.callback_query.message.answer = AsyncMock(
        side_effect=TelegramNetworkError(method=None, message="offline"))
    assert asyncio.run(intake.handle_error(event))

    message.answer.side_effect = TelegramNetworkError(
        method=None, message="offline")
    with pytest.raises(TelegramNetworkError):
        asyncio.run(intake.start_handler(message))
