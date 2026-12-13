import asyncio
import logging
import os

from aiogram import Bot, Dispatcher
from aiogram.client.default import DefaultBotProperties
from dotenv import load_dotenv

from telegram_handlers.intake import router


async def main():
    load_dotenv()
    token = os.getenv("BOT_TOKEN")
    if not token:
        raise RuntimeError("Укажите BOT_TOKEN в .env")

    dispatcher = Dispatcher(disable_fsm=True)
    dispatcher.include_router(router)
    defaults = DefaultBotProperties(link_preview_is_disabled=True)
    await dispatcher.start_polling(Bot(token, default=defaults), reports={})


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    asyncio.run(main())