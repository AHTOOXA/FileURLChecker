import asyncio
import hashlib
import pytest
from unittest.mock import AsyncMock, MagicMock
from aiogram.types import Message
from telegram_handlers import intake


def test_url_syntax():
    for url in ("https://пример.рф/a", "http://127.0.0.1:8080", "http://[::1]"):
        assert intake.valid_url(url), url
    for url in ("", "word", "ftp://x", "https://", "https://a b", "https://x:70000",
                "http://x:", "http://[::1]junk", "http://999.0.0.0", "https://-a.ru",
                "https://a..b", "https://a\\b", "https://x/" + "a" * 2048):
        assert not intake.valid_url(url), url


@pytest.fixture
def message():
    msg = AsyncMock()
    msg.chat.id, msg.from_user.id = 1, 2
    msg.answer.return_value.message_id = 3
    return msg


def test_menu(message):
    asyncio.run(intake.start_handler(message))
    message.answer.assert_awaited_once_with(intake.MENU_TEXT, reply_markup=intake.MENU)
    cb = AsyncMock()
    cb.message = MagicMock(spec=Message)
    cb.message.edit_text = AsyncMock()
    buttons = intake.RESULT.inline_keyboard[0]
    assert [button.text for button in buttons] == ["Отчёт", "Новая проверка"]
    for button in intake.MENU.inline_keyboard[0] + [intake.HOME, buttons[1]]:
        cb.data = button.callback_data
        asyncio.run(intake.choose(cb, {}))
        text = cb.message.edit_text.await_args.args[0]
        assert text == intake.PROMPTS.get(cb.data, intake.MENU_TEXT)


@pytest.mark.parametrize(("blocks", "written", "success"), [
    ([b"a", b"bc"], b"abc", True),
    ([b"a", b"bcd"], b"a", False),
    ([b"a"], b"a", False),
])
def test_download_size(tmp_path, blocks, written, success):
    async def stream(url):
        for block in blocks:
            yield block

    bot = MagicMock()
    bot.get_file = AsyncMock(return_value=MagicMock(file_path="telegram-file"))
    bot.session.stream_content = stream
    path = tmp_path / "document"
    error = asyncio.run(intake.download_file(bot, MagicMock(file_size=3), path))
    assert (error is None) == success
    assert path.read_bytes() == written


def test_file_result(message, monkeypatch, tmp_path):
    async def download(bot, doc, path):
        path.write_bytes(b"abc")

    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    monkeypatch.setattr(intake, "download_file", download)
    message.document.file_name, message.document.file_size = "a.zip", 3
    reports = {}
    asyncio.run(intake.document_handler(message, reports))
    brief = message.answer.await_args.args[0]
    assert "Недостаточно данных" in brief and "SHA-256" not in brief
    report = reports[1, 2, 3]
    assert hashlib.sha256(b"abc").hexdigest() in report
    assert "Структура ZIP" in report and "Тип по содержимому: Не проверено" in report
    assert list(tmp_path.iterdir()) == []


def test_file_rejected(message):
    message.document.file_name, message.document.file_size = "a.bin", 1
    asyncio.run(intake.document_handler(message, {}))
    message.bot.get_file.assert_not_awaited()
    assert "не поддерживается" in message.answer.await_args.args[0]


def test_download_failure(message, monkeypatch, tmp_path):
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    message.document.file_name, message.document.file_size = "a.pdf", 1
    message.bot.get_file.side_effect = OSError("private")
    asyncio.run(intake.document_handler(message, {}))
    reply = message.answer.await_args.args[0]
    assert "Не удалось скачать файл" in reply and "private" not in reply
    assert list(tmp_path.iterdir()) == []


def test_analyzer_errors(tmp_path, monkeypatch):
    broken = MagicMock(side_effect=OSError())
    monkeypatch.setattr(
        "analyzers.file_signature.analyze_signature", broken, raising=False
    )
    checks = intake.file_checks(tmp_path / "missing", {"extension": "pdf"})
    assert checks["signature"]["status"] == checks["sha256"]["status"] == "error"
    assert "zip" not in checks


def test_url_result(message):
    reports = {}
    message.text = "https://user:pass@example.org/path?secret=1"
    asyncio.run(intake.text_handler(message, reports))
    assert "example.org" in message.answer.await_args.args[0]
    assert "Недостаточно данных" in message.answer.await_args.args[0]
    assert "URLhaus" in reports[1, 2, 3]
    assert "secret" not in reports[1, 2, 3] and "pass" not in reports[1, 2, 3]
    message.text = "not a URL"
    asyncio.run(intake.text_handler(message, reports))
    assert message.answer.await_args.kwargs["reply_markup"] == intake.BACK


def test_report_button():
    cb = AsyncMock()
    cb.message = MagicMock(spec=Message)
    cb.message.chat = MagicMock(id=1)
    cb.message.message_id, cb.from_user.id, cb.data = 3, 2, "details"
    cb.message.edit_text = AsyncMock()
    reports = {(1, 2, 3): "первый", (1, 2, 4): "второй"}
    asyncio.run(intake.choose(cb, reports))
    cb.message.edit_text.assert_awaited_once_with(
        "первый", parse_mode="HTML", reply_markup=intake.BACK
    )
    cb.from_user.id = 9
    asyncio.run(intake.choose(cb, reports))
    assert cb.answer.await_args.kwargs["show_alert"]
    assert cb.message.edit_text.await_count == 1


def test_short_verdicts():
    for signals, title in [(["known_malicious"], "Обнаружены признаки угрозы"),
                           (["lookalike_host"], "Подозрительно"),
                           ([], "Известных признаков угроз не найдено")]:
        checks = {"url": {"status": "ok", "signals": signals}}
        brief, details = intake.format_result("https://example.org", checks)
        assert title in brief and "Совет:" in brief and "/100" not in brief
        assert "/100" in details


def test_repeated_click():
    from aiogram.exceptions import TelegramBadRequest

    cb = AsyncMock()
    cb.data = "menu"
    cb.message = MagicMock(spec=Message)
    cb.message.edit_text = AsyncMock(
        side_effect=TelegramBadRequest(method=None, message="message is not modified")
    )
    cb.message.answer = AsyncMock()
    asyncio.run(intake.choose(cb, {}))
    cb.answer.assert_awaited_once()
    cb.message.answer.assert_not_awaited()


def test_error_reply():
    event = MagicMock()
    event.exception = OSError("private")
    event.update.callback_query = None
    event.update.message = MagicMock(spec=Message)
    event.update.message.answer = AsyncMock()
    assert asyncio.run(intake.handle_error(event))
    reply = event.update.message.answer.await_args
    assert "private" not in reply.args[0]
    assert reply.kwargs["reply_markup"] == intake.BACK