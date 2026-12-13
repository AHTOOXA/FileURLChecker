from html import escape
from urllib.parse import urlsplit

LABELS = {
    "metadata": "Имя и размер", "sha256": "SHA-256",
    "signature": "Формат по содержимому (Magic Bytes)",
    "zip": "Структура ZIP", "url": "Структура и домен ссылки",
    "virustotal": "VirusTotal", "urlhaus": "URLhaus",
    "file_reputation": "Репутация файла (VirusTotal)",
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
        "Известных признаков угроз не найдено",
        "Доступные проверки не обнаружили угроз.",
        "Открывайте только из надёжных источников. "
        "Полная безопасность не гарантируется.",
    ),
    "Недостаточно данных": (
        "Недостаточно данных", "Не все проверки удалось выполнить.",
        "Не открывайте, если не доверяете отправителю.",
    ),
}


def readable_size(size: int | None) -> str:
    """Переводит size в удобные единицы или возвращает «Не проверено».

    :param size: Размер файла в байтах.
    :type size: int | None
    :returns: Байты, КиБ, МиБ или «Не проверено» для некорректного размера.
    :rtype: str
    """
    if type(size) is not int or size < 0:
        return "Не проверено"
    if size < 1024:
        return f"{size} байт"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} КиБ"
    return f"{size / (1024 * 1024):.1f} МиБ"


def check_text(source: str, record: dict | None) -> str:
    """По имени source и записи record возвращает текст одной проверки.

    :param source: Имя проверки из LABELS.
    :type source: str
    :param record: Запись со status, details; у сигнатуры также
        detected_type и matches_extension.
    :type record: dict | None
    :returns: Экранированный HTML-текст проверки или «Не проверено».
    :rtype: str
    """
    if not isinstance(record, dict) or record.get("status") != "ok":
        return "Не проверено"
    if source == "signature":
        detected = record.get("detected_type")
        if not isinstance(detected, str) or not detected:
            return "Формат не определён"
        match = record.get("matches_extension")
        if match is True:
            result = "совпадает с расширением"
        elif match is False:
            result = "не совпадает с расширением"
        else:
            result = "сравнение с расширением не выполнено"
        return escape(detected[:80]) + ", " + result
    details = record.get("details")
    if isinstance(details, list):
        rows = [escape(row[:120])
                for row in details[:3] if isinstance(row, str)]
        if rows:
            return "; ".join(rows)
    return "Проверка выполнена"


def format_result(name: str, checks: dict, risk: dict) -> tuple[str, str]:
    """По name, checks и risk возвращает краткий итог и HTML-отчёт.

    :param name: Имя файла или нормализованный URL.
    :type name: str
    :param checks: Имя проверки -> запись. Метаданные: name, size, extension;
        SHA-256: status и value; остальные: status, signals и details.
    :type checks: dict
    :param risk: Результат assess_risk: verdict, score, done, missing и
        findings.
    :type risk: dict
    :returns: Краткий результат и подробный HTML-отчёт.
        Пароли и параметры запроса URL в отчёт не включаются.
    :rtype: tuple[str, str]
    """
    title, reason, advice = MESSAGES[risk["verdict"]]
    is_file = "metadata" in checks
    label = "Файл" if is_file else "Ссылка"
    if is_file:
        address = name
        short_name = name
    else:
        parts = urlsplit(name)
        short_name = parts.hostname or "Не определён"
        address = f"{parts.scheme}://{parts.netloc.rsplit('@',
                                                          1)[-1]}{parts.path}"
    brief = (f"{label}: <code>{escape(short_name[:255])}</code>\n\n"
             f"<b>{title}</b>\n{reason}\n\nСовет: {advice}")
    lines = ["<b>Подробный отчёт</b>",
             f"{label}: <code>{escape(address[:512])}</code>"]
    if is_file:
        meta = checks["metadata"]
        lines.append("Размер: " + readable_size(meta.get("size")))
        lines.append("Расширение: " + escape(meta.get("extension", "")[:20]))
        record = checks.get("sha256")
        digest = record.get("value") if isinstance(record, dict) else None
        if (isinstance(record, dict) and record.get("status") == "ok"
                and isinstance(digest, str) and len(digest) == 64
                and all(char in "0123456789abcdef"
                        for char in digest.lower())):
            lines.append(f"SHA-256: <code>{digest}</code>")
        else:
            lines.append("SHA-256: Не проверено")
    for source in LABELS:
        if source in checks and source != "sha256":
            lines.append(LABELS[source] + ": " +
                         check_text(source, checks[source]))
    done = ", ".join(LABELS.get(key, key)
                     for key in risk["done"]) or "Не проверено"
    missing = ", ".join(LABELS.get(key, key)
                        for key in risk["missing"]) or "нет"
    findings = ", ".join(risk["findings"])[:500]
    if not findings:
        findings = (
            "не выявлены доступными проверками"
            if risk["done"] else "Не проверено"
        )
    score = f"{risk['score']}/100" if risk["done"] else "Не проверено"
    lines.extend([
        "", f"Оценка риска: {score}",
        "Баллы не означают вероятность заражения.",
        "Выполненные проверки: " + escape(done),
        "Недоступные проверки: " + escape(missing),
        "Обнаруженные признаки: " + escape(findings),
        "Рекомендации: " + advice,
    ])
    return brief, "\n".join(lines)
