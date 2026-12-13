import asyncio
import ipaddress
import logging
from contextlib import aclosing
from html import escape
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from aiogram import F, Router
from aiogram.exceptions import TelegramAPIError, TelegramBadRequest
from aiogram.filters import CommandStart
from aiogram.types import (
    CallbackQuery, ErrorEvent, InlineKeyboardButton, InlineKeyboardMarkup, Message,
)

from analyzers.file_metadata import (
    MAX_FILE_SIZE, SUPPORTED, inspect_metadata, sha256_file,
)
from risk import assess_risk

logger = logging.getLogger(__name__)
router = Router()
MAX_URL_LENGTH = 2048
REPORT_LIMIT = 256
MENU_TEXT = "File & URL Checker\n\nПроверка файлов и ссылок на признаки угроз."
MENU = InlineKeyboardMarkup(inline_keyboard=[[
    InlineKeyboardButton(text="Проверить файл", callback_data="file"),
    InlineKeyboardButton(text="Проверить ссылку", callback_data="url"),
]])
HOME = InlineKeyboardButton(text="В меню", callback_data="menu")
BACK = InlineKeyboardMarkup(inline_keyboard=[[HOME]])
RESULT = InlineKeyboardMarkup(inline_keyboard=[[
    InlineKeyboardButton(text="Отчёт", callback_data="details"),
    InlineKeyboardButton(text="Новая проверка", callback_data="menu"),
]])
PROMPTS = {
    "file": "Отправьте файл для проверки.\n"
            f"До {MAX_FILE_SIZE // (1024 ** 2)} МиБ. "
            f"Форматы: {', '.join(SUPPORTED).upper()}.",
    "url": "Отправьте ссылку, начинающуюся с http:// или https://.",
}
LABELS = {
    "metadata": "Имя и размер", "sha256": "SHA-256", "signature": "Magic Bytes",
    "zip": "Структура ZIP", "url": "Признаки URL", "virustotal": "VirusTotal",
    "urlhaus": "URLhaus",
}

MESSAGES = {
    "Признаки угрозы": (
        "Обнаружены признаки угрозы", "Проверка подтвердила опасный признак.",
        "Не открывайте.",
    ),
    "Подозрительно": (
        "Подозрительно", "При проверке обнаружены необычные признаки.",
        "Лучше не открывать, если вы не уверены в источнике.",
    ),
    "Известных признаков не найдено": (
        "Известных признаков угроз не найдено", "Доступные проверки не выявили угроз.",
        "Открывайте только из надёжных источников. Безопасность не гарантируется.",
    ),
    "Недостаточно данных": (
        "Недостаточно данных", "Проверка не позволяет сделать надёжный вывод.",
        "Не открывайте, если не доверяете отправителю.",
    ),
}


def valid_url(value: str) -> bool:
    if not value or len(value) > MAX_URL_LENGTH or "\\" in value:
        return False
    for char in value:
        if char.isspace() or not char.isprintable():
            return False
    try:
        parts = urlsplit(value)
        host = parts.hostname
        if parts.scheme not in ("http", "https") or not host:
            return False
        address = parts.netloc.rsplit("@", 1)[-1].lower()
        if address.endswith(":") or parts.port == 0:
            return False
        if "[" in address and not address.startswith("["):
            return False
        if address.startswith("["):
            ipaddress.IPv6Address(host)
            return "%" not in host and (
                address == f"[{host}]" or address.startswith(f"[{host}]:")
            )
        domain = host.removesuffix(".").encode("idna").decode("ascii")
        if all(char in "0123456789." for char in domain):
            ipaddress.IPv4Address(domain)
            return True
        if len(domain) > 253:
            return False
        for label in domain.split("."):
            if not 1 <= len(label) <= 63 or label.strip("-") != label:
                return False
            if not label.replace("-", "").isalnum():
                return False
        return True
    except ValueError:
        return False


async def download_file(bot, doc, path: Path) -> str | None:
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
    try:
        if source == "signature":
            from analyzers.file_signature import analyze_signature as analyze
        elif source == "zip":
            from analyzers.zip_analysis import analyze_zip as analyze
        elif source == "url":
            from analyzers.url_analysis import analyze_url as analyze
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
    checks = {"metadata": meta}
    try:
        checks["sha256"] = {"status": "ok", "signals": [], "value": sha256_file(path)}
    except OSError:
        logger.warning("Не удалось прочитать файл для SHA-256")
        checks["sha256"] = {"status": "error", "signals": []}
    checks["signature"] = local_check("signature", path, meta["extension"])
    if meta["extension"] == "zip":
        checks["zip"] = local_check("zip", path)
    return checks


def format_result(name: str, checks: dict) -> tuple[str, str]:
    risk = assess_risk(checks, list(checks))
    title, reason, advice = MESSAGES[risk["verdict"]]
    is_file = "metadata" in checks
    label = "Файл" if is_file else "Ссылка"
    short_name = name if is_file else urlsplit(name).hostname
    brief = (f"{label}: <code>{escape(short_name)}</code>\n\n<b>{title}</b>\n"
             f"{reason}\n\nСовет: {advice}")
    display_name = name if len(name) <= 512 else name[:511] + "…"
    lines = ["<b>Подробный отчёт</b>", f"{label}: <code>{escape(display_name)}</code>"]
    if is_file:
        meta = checks["metadata"]
        digest = checks["sha256"].get("value")
        file_type = "Не проверено"
        if "signature" in risk["done"]:
            detected = checks["signature"].get("detected_type")
            if isinstance(detected, str) and detected.strip():
                file_type = escape(detected[:100])
        lines.extend([
            f"Размер: {meta['size']} байт",
            f"Расширение: {meta['extension'].upper()}",
            f"Тип по содержимому: {file_type}",
            "SHA-256: " + (f"<code>{digest}</code>" if digest else "Не проверено"),
        ])
    score = f"{risk['score']}/100" if risk["done"] else "Не проверено"
    done = ", ".join(LABELS[key] for key in risk["done"]) or "Не проверено"
    missing = ", ".join(LABELS[key] for key in risk["missing"]) or "нет"
    no_findings = "не выявлены" if risk["done"] else "Не проверено"
    findings = ", ".join(risk["findings"]) or no_findings
    lines.extend([
        f"Баллы риска: {score} (не вероятность заражения)", f"Выполнено: {done}",
        f"Признаки: {findings}", f"Недоступно: {missing}", f"Совет: {advice}",
    ])
    return brief, "\n".join(lines)


async def send_result(message: Message, name: str, checks: dict, reports: dict):
    brief, details = format_result(name, checks)
    sent = await message.answer(brief, parse_mode="HTML", reply_markup=RESULT)
    if message.from_user:
        key = (message.chat.id, message.from_user.id, sent.message_id)
        reports[key] = details
        if len(reports) > REPORT_LIMIT:
            del reports[next(iter(reports))]


@router.message(CommandStart())
async def start_handler(message: Message):
    await message.answer(MENU_TEXT, reply_markup=MENU)


@router.callback_query(F.data.in_({"file", "url", "menu", "details"}))
async def choose(callback: CallbackQuery, reports: dict):
    message = callback.message
    if not isinstance(message, Message):
        await callback.answer()
        return
    keyboard = BACK
    if callback.data == "details":
        key = (message.chat.id, callback.from_user.id, message.message_id)
        text = reports.get(key)
        if text is None:
            await callback.answer("Начните свою проверку для отчёта.", show_alert=True)
            return
    elif callback.data == "menu":
        text, keyboard = MENU_TEXT, MENU
    else:
        text = PROMPTS[callback.data]
    await callback.answer()
    mode = "HTML" if callback.data == "details" else None
    try:
        await message.edit_text(text, parse_mode=mode, reply_markup=keyboard)
    except TelegramBadRequest as exc:
        if "message is not modified" not in exc.message.lower():
            await message.answer(text, parse_mode=mode, reply_markup=keyboard)


@router.message(F.document)
async def document_handler(message: Message, reports: dict):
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
    await send_result(message, doc.file_name, checks, reports)
    logger.info("Проверка документа завершена")


@router.message()
async def text_handler(message: Message, reports: dict):
    url = (message.text or "").strip()
    if not valid_url(url):
        logger.info("Отклонён ввод")
        await message.answer("Пришлите документ или ссылку с http:// либо https://.",
                             reply_markup=BACK)
        return
    logger.info("Начало проверки ссылки")
    parts = urlsplit(url)
    address = f"{parts.scheme}://{parts.netloc.rsplit('@', 1)[-1]}{parts.path}"
    record = await asyncio.to_thread(local_check, "url", url)
    checks = {"url": record, "virustotal": None, "urlhaus": None}
    await send_result(message, address, checks, reports)
    logger.info("Проверка ссылки завершена")


@router.error()
async def handle_error(event: ErrorEvent):
    logger.error("Ошибка обработки: %s", type(event.exception).__name__)
    message = event.update.message
    if event.update.callback_query:
        message = event.update.callback_query.message
    if isinstance(message, Message):
        try:
            await message.answer("Не удалось завершить действие. Попробуйте ещё раз.",
                                 reply_markup=BACK)
        except TelegramAPIError:
            logger.warning("Telegram недоступен")
    return True