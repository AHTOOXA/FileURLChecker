from unittest.mock import AsyncMock, MagicMock

import pytest
from aiogram.types import Message


@pytest.fixture(autouse=True)
def no_real_keys(monkeypatch):
    """Исключает реальные API-ключи из всех тестов."""
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "")
    monkeypatch.setenv("URLHAUS_AUTH_KEY", "")
    monkeypatch.setattr(
        "socket.socket.connect",
        MagicMock(side_effect=AssertionError("Сеть запрещена в тестах")))


@pytest.fixture
def message():
    """Сообщение Telegram с подменённой отправкой ответа."""
    msg = AsyncMock()
    msg.chat.id, msg.from_user.id = 1, 2
    msg.answer.return_value.message_id = 3
    return msg


@pytest.fixture
def callback():
    """Нажатие кнопки в сообщении того же пользователя."""
    click = AsyncMock()
    click.from_user.id = 2
    click.message = MagicMock(spec=Message)
    click.message.chat = MagicMock(id=1)
    click.message.message_id = 3
    click.message.edit_text = AsyncMock()
    click.message.answer = AsyncMock()
    return click
