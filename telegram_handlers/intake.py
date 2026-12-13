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
from analyzers.reputation import check_reputation
from analyzers.url_analysis import analyze_url
from risk import assess_risk
from telegram_handlers.output import send_result

logger = logging.getLogger(__name__)
router = Router()
MENU_TEXT = "File & URL Checker\n\nПроверка файлов и ссылок на признаки угроз."
MENU = InlineKeyboardMarkup(inline_keyboard=[[
    InlineKeyboardButton(text="Проверить файл", callback_data="file"),
    InlineKeyboardButton(text="Проверить ссылку", callback_data="url"),
]])
HOME = InlineKeyboardButton(text="В меню", callback_data="menu")
BACK = InlineKeyboardMarkup(inline_keyboard=[[HOME]])
PROMPTS = {
    "file": "Отправьте файл для проверки.\n"
            f"До {MAX_FILE_SIZE // (1024 ** 2)} МиБ. "
            f"Форматы: {', '.join(SUPPORTED).upper()}.",
    "url": "Отправьте ссылку, начинающуюся с http:// или https://.",
}


async def download_file(bot, doc, path: Path) -> str | None:
    """Через bot сохраняет doc в path. Возвращает текст ошибки или None."""
    limit = min(doc.file_size, MAX_FILE_SIZE)
    written = 0
    try:
        info = await bot.get_file(doc.file_id)
        if not info.file_path:
            return "Telegram не предоставил файл."
        url = bot.session.api.file_url(bot.token, info.file_path)
        with path.open("wb") as stream:
            async with aclosing(bot.session.stream_content(url)) as blocks:
                async for block in blocks:
                    written += len(block)
                    if written > limit:
                        return "Размер отличается от заявленного."
                    stream.write(block)
    except Exception as exc:
        logger.warning("Сбой скачивания (%s)", type(exc).__name__)
        return "Не удалось скачать файл. Попробуйте ещё раз."
    if written != doc.file_size:
        return "Размер отличается от заявленного."
    return None


def local_check(source: str, *args) -> dict:
    """Вызывает source с args. Возвращает запись проверки или статус сбоя."""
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
        return {"status": "error", "signals": []}


def file_checks(path: Path, meta: dict) -> dict:
    """По пути path и метаданным meta возвращает словарь файловых проверок."""
    checks = {"metadata": meta}
    try:
        checks["sha256"] = {"status": "ok",
                            "signals": [], "value": sha256_file(path)}
    except OSError:
        logger.warning("Не удалось прочитать файл для SHA-256")
        checks["sha256"] = {"status": "error", "signals": []}
    checks["signature"] = local_check("signature", path, meta["extension"])
    if meta["extension"] == "zip":
        checks["zip"] = local_check("zip", path)
    return checks


@router.message(CommandStart())
async def start_handler(message: Message):
    """Отвечает на message приветствием и меню. Возвращает None."""
    await message.answer(MENU_TEXT, reply_markup=MENU)


@router.callback_query(F.data.in_({"file", "url", "menu"}))
async def choose(callback: CallbackQuery):
    """По кнопке callback открывает меню или приглашение. Возвращает None."""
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
async def document_handler(message: Message, reports: dict):
    """Проверяет документ message, дополняет reports. Возвращает None."""
    doc = message.document
    if not doc or not doc.file_id:
        await message.answer("Пришлите файл как документ.", reply_markup=BACK)
        return
    meta = inspect_metadata(doc.file_name, doc.file_size)
    if meta["errors"]:
        await message.answer(" ".join(meta["errors"]), reply_markup=BACK)
        return
    logger.info("Начало проверки документа")
    try:
        with TemporaryDirectory() as folder:
            path = Path(folder) / "document"
            error = await download_file(message.bot, doc, path)
            if error:
                logger.info("Загрузка отклонена")
                await message.answer(error, reply_markup=BACK)
                return
            checks = await asyncio.to_thread(file_checks, path, meta)
    except OSError:
        logger.warning("Сбой временного файла")
        await message.answer("Не удалось обработать файл.", reply_markup=BACK)
        return
    await send_result(
        message, doc.file_name, checks, assess_risk(checks, list(checks)),
        reports,
    )
    logger.info("Проверка документа завершена")


@router.message()
async def text_handler(message: Message, reports: dict):
    """Проверяет ссылку message, дополняет reports. Возвращает None."""
    url = (message.text or "").strip()
    record = await asyncio.to_thread(analyze_url, url)
    if record["status"] != "ok":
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
    """Обрабатывает event и уведомляет пользователя. Возвращает True."""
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
