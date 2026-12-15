import asyncio

import pytest
from aiogram.exceptions import TelegramBadRequest, TelegramNetworkError

from telegram_handlers import output


def test_send_and_switch(monkeypatch, message, callback):
    """Проверяет отправку, навигацию, владельца и лимит отчётов."""
    reports = {}
    risk = {"verdict": "Недостаточно данных", "done": [], "missing": ["url"],
            "score": 0, "findings": []}
    asyncio.run(output.send_result(
        message, "https://example.org", {"url": None}, risk, reports))
    assert "Недостаточно данных" in reports[1, 2, 3][0]
    cb = callback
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


def test_edit_errors(callback):
    """Проверяет повторное нажатие и сбой редактирования."""
    callback.data = "details"
    reports = {(1, 2, 3): ("итог", "отчёт")}
    for error in ("message is not modified", "message cannot be edited"):
        callback.message.edit_text.side_effect = TelegramBadRequest(
            method=None, message=error)
        if error == "message is not modified":
            asyncio.run(output.switch_report(callback, reports))
            callback.answer.assert_awaited_once()
        else:
            with pytest.raises(TelegramBadRequest):
                asyncio.run(output.switch_report(callback, reports))
    callback.message = None
    callback.answer.reset_mock()
    asyncio.run(output.switch_report(callback, reports))
    callback.answer.assert_awaited_once()


def test_send_failure(message):
    """Проверяет отсутствие сохранённого отчёта при сбое отправки."""
    message.answer.side_effect = TelegramNetworkError(
        method=None, message="offline")
    risk = {"verdict": "Недостаточно данных", "done": [], "missing": [],
            "score": 0, "findings": []}
    reports = {}
    with pytest.raises(TelegramNetworkError):
        asyncio.run(output.send_result(
            message, "https://example.org", {}, risk, reports))
    assert reports == {}
