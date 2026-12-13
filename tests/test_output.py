import asyncio
from unittest.mock import AsyncMock, MagicMock

from aiogram.exceptions import TelegramBadRequest
from aiogram.types import Message

from telegram_handlers import output


def test_send_and_switch(monkeypatch):
    message = AsyncMock()
    message.chat.id, message.from_user.id = 1, 2
    message.answer.return_value.message_id = 3
    reports = {}
    risk = {"verdict": "Недостаточно данных", "done": [], "missing": ["url"],
            "score": 0, "findings": []}
    asyncio.run(output.send_result(
        message, "https://example.org", {"url": None}, risk, reports))
    assert "Недостаточно данных" in reports[1, 2, 3][0]
    cb = AsyncMock()
    cb.from_user.id = 2
    cb.message = MagicMock(spec=Message)
    cb.message.chat = MagicMock(id=1)
    cb.message.message_id = 3
    cb.message.edit_text = AsyncMock()
    for action, text, keyboard in [
        ("details", reports[1, 2, 3][1], output.DETAILS),
        ("result", reports[1, 2, 3][0], output.RESULT),
    ]:
        cb.data = action
        asyncio.run(output.switch_report(cb, reports))
        cb.message.edit_text.assert_awaited_with(
            text, parse_mode="HTML", reply_markup=keyboard,
            disable_web_page_preview=True,
        )
    cb.from_user.id = 9
    cb.message.edit_text.reset_mock()
    asyncio.run(output.switch_report(cb, reports))
    cb.message.edit_text.assert_not_awaited()
    assert cb.answer.await_args.kwargs["show_alert"]
    monkeypatch.setattr(output, "REPORT_LIMIT", 1)
    message.answer.return_value.message_id = 4
    asyncio.run(output.send_result(
        message, "https://second.org", {"url": None}, risk, reports))
    assert list(reports) == [(1, 2, 4)]


def test_duplicate_click():
    cb = AsyncMock()
    cb.data, cb.from_user.id = "details", 2
    cb.message = MagicMock(spec=Message)
    cb.message.chat = MagicMock(id=1)
    cb.message.message_id = 3
    cb.message.edit_text = AsyncMock(
        side_effect=TelegramBadRequest(
            method=None, message="message is not modified")
    )
    asyncio.run(output.switch_report(cb, {(1, 2, 3): ("итог", "отчёт")}))
    cb.answer.assert_awaited_once()
