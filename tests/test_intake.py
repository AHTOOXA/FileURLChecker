import asyncio
import hashlib
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiogram.types import Message

from telegram_handlers import intake, output


@pytest.fixture
def message():
    """Создаёт поддельное сообщение Telegram без сетевых обращений.

    :returns: Поддельное сообщение с chat.id=1 и from_user.id=2.
    :rtype: unittest.mock.AsyncMock
    """
    msg = AsyncMock()
    msg.chat.id, msg.from_user.id = 1, 2
    msg.answer.return_value.message_id = 3
    return msg


def test_menu(message):
    """Проверяет открытие меню и переходы по кнопкам.

    :param message: Тестовое сообщение Telegram с поддельной отправкой.
    :type message: unittest.mock.AsyncMock
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    asyncio.run(intake.start_handler(message))
    message.answer.assert_awaited_once_with(
        intake.MENU_TEXT, reply_markup=intake.MENU)
    cb = AsyncMock()
    cb.message = MagicMock(spec=Message)
    cb.message.edit_text = AsyncMock()
    buttons = output.RESULT.inline_keyboard[0]
    assert [button.text for button in buttons] == ["Отчёт", "Новая проверка"]
    for button in intake.MENU.inline_keyboard[0] + [intake.HOME, buttons[1]]:
        cb.data = button.callback_data
        asyncio.run(intake.choose(cb))
        text = cb.message.edit_text.await_args.args[0]
        assert text == intake.PROMPTS.get(cb.data, intake.MENU_TEXT)


@pytest.mark.parametrize(("blocks", "written", "success"), [
    ([b"a", b"bc"], b"abc", True),
    ([b"a", b"bcd"], b"a", False),
    ([b"a"], b"a", False),
])
def test_download_size(tmp_path, blocks, written, success):
    """Проверяет точный размер загрузки, превышение и обрыв.

    :param tmp_path: Изолированная временная папка теста.
    :type tmp_path: pathlib.Path
    :param blocks: Последовательность блоков тестовой загрузки.
    :type blocks: list[bytes]
    :param written: Ожидаемое содержимое сохранённого файла.
    :type written: bytes
    :param success: Должна ли загрузка завершиться без исключения.
    :type success: bool
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    async def stream(url):
        """Выдаёт тестовые блоки документа вместо сетевой загрузки.

        :param url: Адрес Telegram; в подмене не используется.
        :type url: str
        :returns: Блоки, заданные в test_download_size.
        :rtype: collections.abc.AsyncIterator[bytes]
        """
        for block in blocks:
            yield block

    bot = MagicMock()
    bot.get_file = AsyncMock(return_value=MagicMock(file_path="telegram-file"))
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


def test_file_result(message, monkeypatch, tmp_path):
    """Проверяет отчёт, маскировку файла и удаление временной папки.

    :param message: Тестовое сообщение Telegram с поддельной отправкой.
    :type message: unittest.mock.AsyncMock
    :param monkeypatch: Подменяет настройки, методы и внешние вызовы на время
        теста.
    :type monkeypatch: pytest.MonkeyPatch
    :param tmp_path: Изолированная временная папка теста.
    :type tmp_path: pathlib.Path
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    async def download(bot, doc, path):
        """Записывает безвредные тестовые данные вместо скачивания.

        :param bot: Тестовый бот; настоящие запросы не выполняются.
        :type bot: aiogram.Bot
        :param doc: Тестовый документ; содержимое заменено данными теста.
        :type doc: aiogram.types.Document
        :param path: Путь, куда записать тестовые данные.
        :type path: pathlib.Path
        :returns: Завершает тестовый шаг без реальных сетевых обращений.
        :rtype: None
        """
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


def test_file_rejected(message):
    """Проверяет отказ до скачивания неподдерживаемого файла.

    :param message: Тестовое сообщение Telegram с поддельной отправкой.
    :type message: unittest.mock.AsyncMock
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    message.document.file_name, message.document.file_size = "a.bin", 1
    asyncio.run(intake.document_handler(message, {}))
    message.bot.get_file.assert_not_awaited()
    assert "не поддерживается" in message.answer.await_args.args[0]


def test_download_failure(message, monkeypatch, tmp_path):
    """Проверяет ответ при сбое загрузки без раскрытия деталей.

    :param message: Тестовое сообщение Telegram с поддельной отправкой.
    :type message: unittest.mock.AsyncMock
    :param monkeypatch: Подменяет настройки, методы и внешние вызовы на время
        теста.
    :type monkeypatch: pytest.MonkeyPatch
    :param tmp_path: Изолированная временная папка теста.
    :type tmp_path: pathlib.Path
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    message.document.file_name, message.document.file_size = "a.pdf", 1
    message.bot.get_file.side_effect = OSError("private")
    asyncio.run(intake.document_handler(message, {}))
    reply = message.answer.await_args.args[0]
    assert "Не удалось скачать файл" in reply and "private" not in reply
    assert list(tmp_path.iterdir()) == []


def test_analyzer_errors(tmp_path, monkeypatch):
    """Проверяет сохранение результатов при сбоях анализаторов.

    :param tmp_path: Изолированная временная папка теста.
    :type tmp_path: pathlib.Path
    :param monkeypatch: Подменяет настройки, методы и внешние вызовы на время
        теста.
    :type monkeypatch: pytest.MonkeyPatch
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    broken = MagicMock(side_effect=OSError())
    monkeypatch.setattr(
        "analyzers.file_signature.analyze_signature", broken, raising=False
    )
    checks = intake.file_checks(tmp_path / "missing", {"extension": "pdf"})
    assert checks["signature"]["status"] == "unavailable"
    assert checks["sha256"]["status"] == "unavailable"
    assert "zip" not in checks


def test_url_result(message):
    """Проверяет отчёт по URL и обработку неверного ввода.

    :param message: Тестовое сообщение Telegram с поддельной отправкой.
    :type message: unittest.mock.AsyncMock
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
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


def test_repeated_click():
    """Проверяет повторное нажатие кнопки меню.

    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    from aiogram.exceptions import TelegramBadRequest

    cb = AsyncMock()
    cb.data = "menu"
    cb.message = MagicMock(spec=Message)
    cb.message.edit_text = AsyncMock(
        side_effect=TelegramBadRequest(
            method=None, message="message is not modified")
    )
    cb.message.answer = AsyncMock()
    asyncio.run(intake.choose(cb))
    cb.answer.assert_awaited_once()
    cb.message.answer.assert_not_awaited()


def test_error_reply():
    """Проверяет понятный ответ при ошибке обработчика.

    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    event = MagicMock()
    event.exception = OSError("private")
    event.update.callback_query = None
    event.update.message = MagicMock(spec=Message)
    event.update.message.answer = AsyncMock()
    assert asyncio.run(intake.handle_error(event))
    reply = event.update.message.answer.await_args
    assert "private" not in reply.args[0]
    assert reply.kwargs["reply_markup"] == intake.BACK


def test_url_reputation_connected(message, monkeypatch):
    """Проверяет красный итог URL на тестовом ответе сервиса.

    :param message: Тестовое сообщение Telegram с поддельной отправкой.
    :type message: unittest.mock.AsyncMock
    :param monkeypatch: Подменяет настройки, методы и внешние вызовы на время
        теста.
    :type monkeypatch: pytest.MonkeyPatch
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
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


def test_file_reputation_connected(message, monkeypatch, tmp_path):
    """Проверяет поиск файла по хешу и красный итог на тестовых данных.

    :param message: Тестовое сообщение Telegram с поддельной отправкой.
    :type message: unittest.mock.AsyncMock
    :param monkeypatch: Подменяет настройки, методы и внешние вызовы на время
        теста.
    :type monkeypatch: pytest.MonkeyPatch
    :param tmp_path: Изолированная временная папка теста.
    :type tmp_path: pathlib.Path
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    async def download(bot, doc, path):
        """Записывает безвредные тестовые данные вместо скачивания.

        :param bot: Тестовый бот; настоящие запросы не выполняются.
        :type bot: aiogram.Bot
        :param doc: Тестовый документ; содержимое заменено данными теста.
        :type doc: aiogram.types.Document
        :param path: Путь, куда записать тестовые данные.
        :type path: pathlib.Path
        :returns: Завершает тестовый шаг без реальных сетевых обращений.
        :rtype: None
        """
        path.write_bytes(b"abc")

    check = MagicMock(return_value={"status": "ok",
                                    "signals": ["known_malicious"]})
    monkeypatch.setattr(intake, "download_file", download)
    monkeypatch.setattr(intake, "check_virustotal", check)
    message.document.file_name, message.document.file_size = "a.txt", 3
    reports = {}
    asyncio.run(intake.document_handler(message, reports, str(tmp_path)))
    check.assert_called_once_with(hashlib.sha256(b"abc").hexdigest(), "file")
    assert "Обнаружены признаки угрозы" in reports[1, 2, 3][0]
    assert "Репутация файла (VirusTotal)" in reports[1, 2, 3][1]
    assert list(tmp_path.iterdir()) == []


def test_download_no_path(tmp_path):
    """Проверяет отсутствие пути к документу в ответе Telegram.

    :param tmp_path: Изолированная временная папка теста.
    :type tmp_path: pathlib.Path
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    bot = MagicMock()
    bot.get_file = AsyncMock(return_value=MagicMock(file_path=None))
    with pytest.raises(ValueError):
        asyncio.run(intake.download_file(
            bot, MagicMock(file_size=1), tmp_path / "file"))


def test_hash_lookup_failure_keeps_signature(tmp_path, monkeypatch):
    """Проверяет локальный анализ при недоступности VirusTotal.

    :param tmp_path: Изолированная временная папка теста.
    :type tmp_path: pathlib.Path
    :param monkeypatch: Подменяет настройки, методы и внешние вызовы на время
        теста.
    :type monkeypatch: pytest.MonkeyPatch
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    path = tmp_path / "a.txt"
    path.write_text("abc")
    monkeypatch.setattr("analyzers.reputation.request_json",
                        MagicMock(side_effect=ConnectionError()))
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test")
    checks = intake.file_checks(path, {"extension": "txt"})
    assert checks["sha256"]["status"] == "ok"
    assert checks["signature"]["status"] == "ok"
    assert checks["file_reputation"]["status"] == "unavailable"


def test_choose_missing_message_and_fallback():
    """Проверяет отсутствующее сообщение и запасной способ показа меню.

    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    from aiogram.exceptions import TelegramBadRequest

    callback = AsyncMock()
    callback.message = None
    asyncio.run(intake.choose(callback))
    callback.answer.assert_awaited_once()
    callback.data = "url"
    callback.message = MagicMock(spec=Message)
    callback.message.edit_text = AsyncMock(side_effect=TelegramBadRequest(
        method=None, message="message cannot be edited"))
    callback.message.answer = AsyncMock()
    asyncio.run(intake.choose(callback))
    callback.message.answer.assert_awaited_once_with(
        intake.PROMPTS["url"], reply_markup=intake.BACK)


def test_no_document_and_missing_temp_folder(message, tmp_path):
    """Проверяет отсутствие документа и временной папки.

    :param message: Тестовое сообщение Telegram с поддельной отправкой.
    :type message: unittest.mock.AsyncMock
    :param tmp_path: Изолированная временная папка теста.
    :type tmp_path: pathlib.Path
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    message.document = None
    asyncio.run(intake.document_handler(message, {}))
    assert "Пришлите файл" in message.answer.await_args.args[0]
    message.document = MagicMock(file_name="a.txt", file_size=1)
    asyncio.run(intake.document_handler(
        message, {}, str(tmp_path / "missing")))
    assert "Не удалось" in message.answer.await_args.args[0]
    message.bot.get_file.assert_not_awaited()


def test_error_reply_when_telegram_unavailable():
    """Проверяет обработку ошибки при недоступном Telegram.

    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    from aiogram.exceptions import TelegramNetworkError

    event = MagicMock()
    event.exception = OSError()
    event.update.callback_query.message = MagicMock(spec=Message)
    event.update.callback_query.message.answer = AsyncMock(
        side_effect=TelegramNetworkError(method=None, message="offline"))
    assert asyncio.run(intake.handle_error(event))


def test_start_send_error(message):
    """Проверяет передачу сбоя отправки общему обработчику.

    :param message: Тестовое сообщение Telegram с поддельной отправкой.
    :type message: unittest.mock.AsyncMock
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    from aiogram.exceptions import TelegramNetworkError

    message.answer.side_effect = TelegramNetworkError(
        method=None, message="offline")
    with pytest.raises(TelegramNetworkError):
        asyncio.run(intake.start_handler(message))
