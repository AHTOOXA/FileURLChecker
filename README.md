# File & URL Checker

Telegram-бот на Python и aiogram 3 для поиска признаков угроз
в файлах и ссылках. Принимает PDF, PNG, JPG/JPEG, ZIP, EXE и TXT до 10 МиБ.
Проверяет метаданные, SHA-256, формат файла, структуру ZIP, домены и репутацию URL.
Подробности доступны по кнопке «Отчёт». Полная безопасность не гарантируется.

## Запуск

Команды выполняются из корня проекта. Проверено на Python 3.15.

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

Создайте локальный `.env` по образцу [.env.example](.env.example).
Заполните `BOT_TOKEN`, для репутации — `VIRUSTOTAL_API_KEY` и `URLHAUS_AUTH_KEY`.
Если `.env` уже есть, дополните его. Ключи храните только локально.

```sh
python bot.py
```

В Telegram отправьте /start. Для тестов выполните `python -m pytest`.

## Команда

| Участник | Часть |
|---|---|
| [Антон](https://github.com/AHTOOXA) | Telegram-интерфейс, метаданные, SHA-256 и оценка риска |
| [Владислав](https://github.com/VladRoshcha7) | Magic Bytes, определение PE и отчёты |
| [Степан](https://github.com/Reecon1) | Анализ ZIP-архивов |
| [Ярослав](https://github.com/yaroslav1122) | URL, Левенштейн, VirusTotal и URLhaus |

Бот удаляет временные файлы, не исполняет их и не извлекает вложения ZIP.
Пользовательские сайты не открываются. Без ключей репутационные проверки недоступны.

[Алгоритмы и ограничения — памятка для защиты](docs/file-risk.md)
