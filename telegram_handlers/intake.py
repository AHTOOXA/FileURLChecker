import asyncio
import logging
from contextlib import aclosing
from pathlib import Path
from tempfile import TemporaryDirectory

from aiogram import F, Router
from aiogram.exceptions import TelegramAPIError, TelegramBadRequest
from aiogram.filters import CommandStart
from aiogram.types import (
    CallbackQuery, ErrorEvent, InlineKeyboardButton, InlineKeyboardMarkup,
    Message,
)

from analyzers.file_metadata import (
    MAX_FILE_SIZE, SUPPORTED, inspect_metadata, sha256_file,
)
from analyzers.reputation import check_reputation, check_virustotal
from analyzers.url_analysis import analyze_url
from risk import assess_risk
from telegram_handlers.output import send_result

logger = logging.getLogger(__name__)
router = Router()
MENU_TEXT = "File & URL Checker\n\nПроверка файлов и ссылок на признаки угроз."
MENU = InlineKeyboardMarkup(inline_keyboard=[[
    InlineKeyboardButton(text="Проверить файл",
                         callback_data="file", style="primary"),
    InlineKeyboardButton(text="Проверить ссылку",
                         callback_data="url", style="primary"),
]])
HOME = InlineKeyboardButton(text="← Назад", callback_data="menu")
BACK = InlineKeyboardMarkup(inline_keyboard=[[HOME]])
PROMPTS = {
    "file": "Отправьте файл для проверки.\n"
            f"До {MAX_FILE_SIZE // (1024 ** 2)} МиБ. "
            f"Форматы: {', '.join(SUPPORTED).upper()}.",
    "url": "Отправьте ссылку, начинающуюся с http:// или https://.",
}


async def download_file(bot, doc, path: Path) -> None:
    """Скачивает документ с ограничением размера.

    :param bot: Бот для получения файла через сервер Telegram.
    :type bot: aiogram.Bot
    :param doc: Документ с проверенным размером.
    :type doc: aiogram.types.Document
    :param path: Путь внутри временной папки; имя пользователя не используется.
    :type path: pathlib.Path
    :returns: Файл записан блоками; фактический размер совпадает с заявленным.
    :rtype: None
    :raises ValueError: Если Telegram не выдал путь или размер отличается.
    :raises OSError: Если скачивание или запись не удались.
    """
    limit = min(doc.file_size, MAX_FILE_SIZE)
    written = 0
    try:
        info = await bot.get_file(doc.file_id)
        if not info.file_path:
            raise ValueError("Telegram не предоставил файл.")
        url = bot.session.api.file_url(bot.token, info.file_path)
        with path.open("wb") as stream:
            async with aclosing(bot.session.stream_content(url)) as blocks:
                async for block in blocks:
                    written += len(block)
                    if written > limit:
                        raise ValueError("Размер отличается от заявленного.")
                    stream.write(block)
    except ValueError:
        raise
    except Exception as exc:
        raise OSError("Не удалось скачать файл. Попробуйте ещё раз.") from exc
    if written != doc.file_size:
        raise ValueError("Размер отличается от заявленного.")


def local_check(source: str, *args) -> dict:
    """Вызывает source с args. Возвращает запись проверки или статус сбоя.

    :param source: signature или zip.
    :type source: str
    :param args: Аргументы выбранного анализатора.
    :type args: tuple
    :returns: Запись анализатора; при исключении status=unavailable,
        signals=[].
        Исключение перехватывается и его тип записывается в журнал.
    :rtype: dict
    """
    try:
        if source == "signature":
            from analyzers.file_signature import analyze_signature as analyze
        elif source == "zip":
            from analyzers.zip_analysis import analyze_zip as analyze
        else:
            raise ValueError(f"Неизвестный анализатор: {source}")
        return analyze(*args)
    except ImportError:
        logger.info("Анализатор недоступен: %s", source)
        return {"status": "unavailable", "signals": []}
    except Exception as exc:
        logger.warning("Сбой анализатора %s (%s)", source, type(exc).__name__)
        return {"status": "unavailable", "signals": []}


def file_checks(path: Path, meta: dict) -> dict:
    """По пути path и метаданным meta возвращает словарь файловых проверок.

    :param path: Путь к скачанному файлу.
    :type path: pathlib.Path
    :param meta: Проверенные name, size, extension, status и signals.
    :type meta: dict
    :returns: metadata — входные метаданные; sha256 — status/signals/value;
        signature и при ZIP zip — локальные результаты; file_reputation —
        запись VirusTotal. Сбои отдельных проверок дают unavailable.
    :rtype: dict
    """
    checks = {"metadata": meta}
    try:
        checks["sha256"] = {"status": "ok",
                            "signals": [], "value": sha256_file(path)}
    except OSError:
        logger.warning("Не удалось прочитать файл для SHA-256")
        checks["sha256"] = {"status": "unavailable", "signals": []}
    checks["signature"] = local_check("signature", path, meta["extension"])
    if meta["extension"] == "zip":
        checks["zip"] = local_check("zip", path)
    if checks["sha256"]["status"] == "ok":
        checks["file_reputation"] = check_virustotal(
            checks["sha256"]["value"], "file")
    else:
        checks["file_reputation"] = {"status": "unavailable", "signals": []}
    return checks


@router.message(CommandStart())
async def start_handler(message: Message):
    """Отвечает на message приветствием и меню. Возвращает None.

    :param message: Сообщение с командой /start.
    :type message: aiogram.types.Message
    :returns: Отправляет главное меню.
    :rtype: None
    :raises aiogram.exceptions.TelegramAPIError: Если Telegram отклонил
        сообщение; ловит handle_error.
    """
    await message.answer(MENU_TEXT, reply_markup=MENU)


@router.callback_query(F.data.in_({"file", "url", "menu"}))
async def choose(callback: CallbackQuery):
    """По кнопке callback открывает меню или приглашение. Возвращает None.

    :param callback: Нажатие file, url или menu.
    :type callback: aiogram.types.CallbackQuery
    :returns: Редактирует меню; при невозможности редактирования отправляет
        новое.
    :rtype: None
    :raises aiogram.exceptions.TelegramAPIError: Если ответить не удалось;
        ловит handle_error.
    """
    message = callback.message
    if not isinstance(message, Message):
        await callback.answer()
        return
    keyboard = BACK
    if callback.data == "menu":
        text, keyboard = MENU_TEXT, MENU
    else:
        text = PROMPTS[callback.data]
    await callback.answer()
    try:
        await message.edit_text(text, reply_markup=keyboard)
    except TelegramBadRequest as exc:
        if "message is not modified" not in exc.message.lower():
            await message.answer(text, reply_markup=keyboard)


@router.message(F.document)
async def document_handler(message: Message, reports: dict,
                           temp_dir: str | None = None):
    """Проверяет документ message, дополняет reports. Возвращает None.

    :param message: Сообщение с документом.
    :type message: aiogram.types.Message
    :param reports: Хранилище: (chat_id, user_id, message_id) -> (итог, отчёт).
    :type reports: dict
    :param temp_dir: Папка временных файлов; None означает системную.
    :type temp_dir: str | None
    :returns: Проверяет файл, отправляет результат и дополняет reports.
        Ошибки ввода и загрузки перехватывает, временную папку удаляет.
    :rtype: None
    :raises aiogram.exceptions.TelegramAPIError: Если ответить не удалось;
        ловит handle_error.
    """
    doc = message.document
    try:
        if not doc or not doc.file_id:
            raise ValueError("Пришлите файл как документ.")
        meta = inspect_metadata(doc.file_name, doc.file_size)
    except ValueError as exc:
        await message.answer(str(exc), reply_markup=BACK)
        return
    logger.info("Начало проверки документа")
    try:
        with TemporaryDirectory(dir=temp_dir) as folder:
            path = Path(folder) / "document"
            await download_file(message.bot, doc, path)
            checks = await asyncio.to_thread(file_checks, path, meta)
    except (OSError, ValueError) as exc:
        logger.warning("Сбой обработки документа (%s)", type(exc).__name__)
        text = str(exc) if isinstance(exc, ValueError) else (
            "Не удалось скачать файл или создать временный файл. "
            "Попробуйте ещё раз.")
        await message.answer(text, reply_markup=BACK)
        return
    await send_result(
        message, doc.file_name, checks, assess_risk(checks, list(checks)),
        reports,
    )
    logger.info("Проверка документа завершена")


@router.message()
async def text_handler(message: Message, reports: dict):
    """Проверяет ссылку message, дополняет reports. Возвращает None.

    :param message: Сообщение со ссылкой.
    :type message: aiogram.types.Message
    :param reports: Хранилище: (chat_id, user_id, message_id) -> (итог, отчёт).
    :type reports: dict
    :returns: Проверяет URL, отправляет результат и дополняет reports.
        Некорректный ввод обрабатывает без прекращения работы бота.
    :rtype: None
    :raises aiogram.exceptions.TelegramAPIError: Если ответить не удалось;
        ловит handle_error.
    """
    url = (message.text or "").strip()
    try:
        record = await asyncio.to_thread(analyze_url, url)
    except (ValueError, UnicodeError):
        logger.info("Отклонён ввод")
        await message.answer(
            "Пришлите документ или ссылку с http:// либо https://.",
            reply_markup=BACK)
        return
    logger.info("Начало проверки ссылки")
    address = record["normalized_url"]
    checks = {"url": record}
    checks.update(await asyncio.to_thread(check_reputation, address))
    await send_result(
        message, address, checks, assess_risk(checks, list(checks)), reports
    )
    logger.info("Проверка ссылки завершена")


@router.error()
async def handle_error(event: ErrorEvent):
    """Обрабатывает event и уведомляет пользователя. Возвращает True.

    :param event: Ошибка обработчика с исходным обновлением Telegram.
    :type event: aiogram.types.ErrorEvent
    :returns: True: ошибка обработана; пользователю отправлено краткое
        сообщение.
        Если Telegram недоступен, пишет предупреждение без повторного сбоя.
    :rtype: bool
    """
    logger.error("Ошибка обработки: %s", type(event.exception).__name__)
    message = event.update.message
    if event.update.callback_query:
        message = event.update.callback_query.message
    if isinstance(message, Message):
        try:
            await message.answer(
                "Не удалось завершить действие. Попробуйте ещё раз.",
                reply_markup=BACK)
        except TelegramAPIError:
            logger.warning("Telegram недоступен")
    return True
