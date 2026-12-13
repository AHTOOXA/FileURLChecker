import logging

from aiogram import F, Router
from aiogram.exceptions import TelegramBadRequest
from aiogram.types import (
    CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup, Message,
)

from report import format_result

logger = logging.getLogger(__name__)
router = Router()
REPORT_LIMIT = 256
RESULT = InlineKeyboardMarkup(inline_keyboard=[[
    InlineKeyboardButton(text="Отчёт", callback_data="details"),
    InlineKeyboardButton(text="Новая проверка",
                         callback_data="menu", style="primary"),
]])
DETAILS = InlineKeyboardMarkup(inline_keyboard=[
    [InlineKeyboardButton(text="Назад к результату", callback_data="result")],
    [InlineKeyboardButton(text="Новая проверка",
                          callback_data="menu", style="primary")],
])


async def send_result(message: Message, name: str, checks: dict,
                      risk: dict, reports: dict):
    """По name, checks и risk отвечает на message и дополняет reports.

    :param message: Сообщение пользователя для ответа.
    :type message: aiogram.types.Message
    :param name: Имя файла или URL.
    :type name: str
    :param checks: Результаты анализаторов для format_result.
    :type checks: dict
    :param risk: Результат assess_risk.
    :type risk: dict
    :param reports: Хранилище: (chat_id, user_id, message_id) -> (итог, отчёт).
    :type reports: dict
    :returns: Отправляет итог и сохраняет пару текстов; хранит не более 256
        отчётов.
    :rtype: None
    :raises aiogram.exceptions.TelegramAPIError: Если отправка не удалась;
        ловит handle_error.
    """
    brief, details = format_result(name, checks, risk)
    sent = await message.answer(
        brief, parse_mode="HTML", reply_markup=RESULT,
        disable_web_page_preview=True,
    )
    if message.from_user:
        key = (message.chat.id, message.from_user.id, sent.message_id)
        reports[key] = (brief, details)
        if len(reports) > REPORT_LIMIT:
            del reports[next(iter(reports))]
    logger.info("Результат проверки отправлен")


@router.callback_query(F.data.in_({"details", "result"}))
async def switch_report(callback: CallbackQuery, reports: dict):
    """По callback выбирает экран проверки из reports. Возвращает None.

    :param callback: Нажатие details или result.
    :type callback: aiogram.types.CallbackQuery
    :param reports: Хранилище: (chat_id, user_id, message_id) -> (итог, отчёт).
    :type reports: dict
    :returns: Переключает экраны только своей проверки; при отсутствии отчёта
        предлагает начать новую. Повторное нажатие не создаёт ошибку.
    :rtype: None
    :raises aiogram.exceptions.TelegramAPIError: Если редактирование не
        удалось; ловит handle_error.
    """
    message = callback.message
    if not isinstance(message, Message):
        await callback.answer()
        return
    key = (message.chat.id, callback.from_user.id, message.message_id)
    saved = reports.get(key)
    if saved is None:
        await callback.answer(
            "Отчёт недоступен. Начните свою проверку.", show_alert=True
        )
        return
    await callback.answer()
    brief, details = saved
    text, keyboard = brief, RESULT
    if callback.data == "details":
        text, keyboard = details, DETAILS
    try:
        await message.edit_text(
            text, parse_mode="HTML", reply_markup=keyboard,
            disable_web_page_preview=True,
        )
    except TelegramBadRequest as exc:
        if "message is not modified" not in exc.message.lower():
            logger.warning("Не удалось переключить экран отчёта")
            raise
