import pytest

from report import MESSAGES, check_text, format_result, readable_size


def assessment(level, done=None, missing=None):
    """Создаёт техническую оценку для тестирования форматирования.

    :param level: Проверяемый вердикт из MESSAGES.
    :type level: str
    :param done: Имена выполненных проверок.
    :type done: list[str] | None
    :param missing: Имена недоступных проверок.
    :type missing: list[str] | None
    :returns: verdict, done, missing, score=40 и пустой findings.
    :rtype: dict
    """
    return {"verdict": level, "done": done or [], "missing": missing or [],
            "score": 40, "findings": []}


def test_sizes():
    """Проверяет единицы размера и неизвестные значения.

    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    assert readable_size(512) == "512 байт"
    assert readable_size(1024) == "1.0 КиБ"
    assert readable_size(1024 * 1024) == "1.0 МиБ"
    for size in (None, -1, True):
        assert readable_size(size) == "Не проверено"


@pytest.mark.parametrize("level", list(MESSAGES))
def test_verdicts(level):
    """Проверяет краткий итог и отчёт для каждого из четырёх статусов.

    :param level: Проверяемый вердикт из MESSAGES.
    :type level: str
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    checks = {"url": {"status": "ok", "signals": []}}
    brief, details = format_result(
        "https://example.org", checks, assessment(level, ["url"]))
    assert MESSAGES[level][0] in brief and "Совет:" in brief
    assert "Оценка риска" not in brief and "/100" not in brief
    assert "40/100" in details and "Рекомендации:" in details


def test_file_details():
    """Проверяет экранирование имени и технические поля отчёта.

    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    checks = {
        "metadata": {
            "size": 2048, "extension": "pdf", "status": "ok", "signals": [],
        },
        "sha256": {"status": "ok", "value": "a" * 64},
        "signature": {
            "status": "ok", "detected_type": "PDF", "matches_extension": True,
        },
        "zip": {"status": "unavailable"},
    }
    brief, details = format_result("a<&.pdf", checks,
                                   assessment(
                                       "Недостаточно данных",
                                       ["metadata"], ["zip"],
                                   ))
    assert "a&lt;&amp;.pdf" in brief
    assert "SHA-256" not in brief and "Magic Bytes" not in brief
    assert "2.0 КиБ" in details and f"<code>{'a' * 64}</code>" in details
    assert "PDF, совпадает с расширением" in details
    assert "Структура ZIP: Не проверено" in details


def test_unknown_values():
    """Проверяет отсутствие вымышленных значений в отчёте.

    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    checks = {"metadata": {}, "sha256": {"status": "error", "value": "<bad>"},
              "signature": None}
    brief, details = format_result(
        "a.pdf", checks, assessment("Недостаточно данных"))
    assert "SHA-256: Не проверено" in details and "<bad>" not in details
    assert "Оценка риска: Не проверено" in details
    assert check_text("signature", {"status": "ok"}) == "Формат не определён"
    assert "не совпадает" in check_text(
        "signature", {"status": "ok", "detected_type": "PE",
                      "matches_extension": False}
    )


def test_url_details():
    """Проверяет скрытие секретов URL и ограничение длины деталей.

    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    checks = {"url": {
        "status": "ok", "details": ["Домен: пример.рф", "<b>проверка</b>"],
    },
        "virustotal": None, "urlhaus": None}
    brief, details = format_result(
        "https://user:password@example.org/path?secret=1#token",
        checks, assessment("Недостаточно данных", ["url"], [
                           "virustotal", "urlhaus"]),
    )
    assert "<code>example.org</code>" in brief and "/path" not in brief
    assert "https://example.org/path" in details
    for secret in ("user:", "password", "secret", "#token"):
        assert secret not in brief + details
    assert "&lt;b&gt;проверка&lt;/b&gt;" in details
    assert "URLhaus: Не проверено" in details
    checks["url"]["details"] = ["x" * 10000] * 100
    assert len(format_result("https://example.org", checks,
                             assessment("Недостаточно данных"))[1]) < 4096
