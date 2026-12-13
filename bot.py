import argparse
import asyncio
import logging
import os
from pathlib import Path

from aiogram import Bot, Dispatcher
from aiogram.client.default import DefaultBotProperties
from dotenv import load_dotenv

from telegram_handlers.intake import router
from telegram_handlers.output import router as output_router


async def main(env_file: str = ".env", temp_dir: str | None = None):
    """Загружает настройки и запускает бота.

    :param env_file: Путь к UTF-8 файлу настроек; по умолчанию .env.
    :type env_file: str
    :param temp_dir: Папка загрузок; None выбирает системную временную папку.
    :type temp_dir: str | None
    :returns: Работает до остановки; закрывает сессию Telegram.
    :rtype: None
    :raises ValueError: Если настройки, токен или временная папка некорректны.
    :raises OSError: Если настройки невозможно прочитать.
    :raises Exception: Ошибка запуска или polling; обрабатывается при запуске
        скрипта.
    """
    if Path(env_file).is_file():
        load_dotenv(env_file, encoding="utf-8")
    elif env_file != ".env":
        raise ValueError("Файл настроек не найден.")
    if temp_dir is not None:
        folder = Path(temp_dir)
        if not folder.is_dir():
            raise ValueError("Папка временных файлов не найдена.")
        temp_dir = str(folder)
    token = os.getenv("BOT_TOKEN")
    if not token:
        raise ValueError("Укажите BOT_TOKEN в .env или переменных окружения.")
    dispatcher = Dispatcher(disable_fsm=True)
    dispatcher.include_router(router)
    dispatcher.include_router(output_router)
    defaults = DefaultBotProperties(link_preview_is_disabled=True)
    async with Bot(token, default=defaults) as bot:
        await dispatcher.start_polling(bot, reports={}, temp_dir=temp_dir)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    parser = argparse.ArgumentParser(description="File & URL Checker")
    parser.add_argument("--env-file", default=".env",
                        help="путь к файлу настроек (по умолчанию .env)")
    parser.add_argument("--temp-dir", default=None,
                        help="папка загрузок (по умолчанию системная)")
    args = parser.parse_args()
    try:
        asyncio.run(main(args.env_file, args.temp_dir))
    except KeyboardInterrupt:
        logging.info("Бот остановлен")
    except Exception as exc:
        logging.error("Бот не запущен или остановлен из-за ошибки (%s)",
                      type(exc).__name__)
        raise SystemExit(1)
