import asyncio
from unittest.mock import AsyncMock

from aiogram import Bot, Dispatcher
from aiogram.types import Message, Update

import bot as app
from telegram_handlers.intake import MENU_TEXT


def test_bot_navigation(monkeypatch, tmp_path):
    """Проверяет сценарии Telegram через настоящий Dispatcher без сети."""
    async def conversation():
        """Выполняет обмен тестовыми обновлениями через Dispatcher."""
        screens = []
        number = 100
        session = AsyncMock()
        bot = Bot("123:offline", session=session)
        dispatcher = Dispatcher(disable_fsm=True)
        sender = {"id": 77, "is_bot": False, "first_name": "Антон"}
        chat = {"id": 77, "type": "private"}

        async def request(bot, method, **kwargs):
            """Подменяет запрос Telegram и сохраняет показанные экраны."""
            nonlocal number
            if method.__api_method__ == "answerCallbackQuery":
                return True
            number += 1
            reply = Message.model_validate({
                "message_id": getattr(method, "message_id", None) or number,
                "date": 123, "chat": chat, "text": method.text,
                "reply_markup": method.reply_markup,
            }, context={"bot": bot})
            screens.append(reply)
            return reply

        session.side_effect = request

        async def download(bot, doc, path):
            """Записывает безвредные тестовые данные вместо скачивания."""
            path.write_bytes(b"hello")

        async def polling(bot, reports, temp_dir):
            """Выполняет тестовую беседу вместо настоящего polling."""
            async def send(payload):
                """Передаёт тестовое сообщение обработчикам."""
                update = Update.model_validate({
                    "update_id": number,
                    "message": {
                        "message_id": number, "date": 123, "chat": chat,
                        "from": sender, **payload},
                }, context={"bot": bot})
                await dispatcher.feed_update(
                    bot, update, reports=reports, temp_dir=temp_dir)
                return screens[-1]

            async def click(screen, label):
                """Передаёт нажатие выбранной кнопки обработчикам."""
                button = next(b for row in screen.reply_markup.inline_keyboard
                              for b in row if b.text == label)
                update = Update.model_validate({
                    "update_id": number, "callback_query": {
                        "id": str(number), "from": sender,
                        "chat_instance": "test",
                        "message": screen.model_dump(by_alias=True),
                        "data": button.callback_data,
                    },
                }, context={"bot": bot})
                await dispatcher.feed_update(
                    bot, update, reports=reports, temp_dir=temp_dir)
                return screens[-1]

            for kind in ("file", "url"):
                before = len(screens)
                menu = await send({"text": "/start"})
                await click(
                    menu, "Проверить файл" if kind == "file"
                    else "Проверить ссылку"
                )
                payload = {"text": "https://example.org"}
                if kind == "file":
                    payload = {"document": {
                        "file_id": "1", "file_unique_id": "u",
                        "file_name": "hello.txt", "file_size": 5,
                    }}
                result = await send(payload)
                assert "SHA-256" not in result.text
                assert len(screens) == before + 3
                details = await click(result, "Отчёт")
                assert details.message_id == result.message_id
                assert "Подробный отчёт" in details.text
                if kind == "file":
                    assert "2cf24dba" in details.text and "TXT" in details.text
                else:
                    assert "URLhaus: Не проверено" in details.text
                brief = await click(details, "Назад к результату")
                assert brief.text == result.text
                menu = await click(brief, "Новая проверка")
                assert menu.text == MENU_TEXT
            assert len(reports) == 2

        monkeypatch.setattr("telegram_handlers.intake.download_file", download)
        monkeypatch.setattr(app, "load_dotenv", lambda *args, **kwargs: None)
        monkeypatch.setenv("BOT_TOKEN", "123:offline")
        monkeypatch.setattr(app, "Bot", lambda *args, **kwargs: bot)
        monkeypatch.setattr(app, "Dispatcher", lambda **kwargs: dispatcher)
        monkeypatch.setattr(dispatcher, "start_polling", polling)
        monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
        await app.main(temp_dir=str(tmp_path))
        assert list(tmp_path.iterdir()) == []
        await dispatcher.storage.close()

    asyncio.run(conversation())
