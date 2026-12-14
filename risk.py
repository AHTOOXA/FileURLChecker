import logging

logger = logging.getLogger(__name__)
SIGNALS = {
    "url_suspicious": ("host", 20, "Необычные признаки ссылки"),
    "reputation_suspicious": (
        "reputation", 35, "Подозрительная репутационная отметка"
    ),
    "double_extension": ("name", 15, "Несколько известных расширений"),
    "executable": ("type", 20, "Исполняемый формат"),
    "signature_mismatch": ("type", 40, "Сигнатура расходится с расширением"),
    "archive_suspicious": ("archive", 35, "Подозрительная структура архива"),
    "lookalike_host": ("host", 35, "Домен похож на другой домен"),
    "known_malicious": ("reputation", 70, "Источник репутации отметил угрозу"),
}
SUSPICIOUS = 35
THREAT = 70


def assess_risk(results: dict, expected: list[str] | tuple[str, ...]) -> dict:
    """Оценивает риск и полноту выполненных проверок.

    :param results: Имя проверки -> запись с полями status и signals.
    :type results: dict
    :param expected: Имена ожидаемых проверок, без повторений.
    :type expected: list[str] | tuple[str, ...]
    :returns: level — технический уровень; verdict — итог для пользователя;
        score — баллы 0..100, не вероятность; done/missing — имена
        выполненных/недоступных проверок; findings — пояснения признаков;
        coverage — доля выполненных 0..1; explanation — техническая сводка.
    :rtype: dict
    """
    done = []
    missing = []
    findings = []
    weights = {}
    confirmed = False
    for source in expected:
        result = results.get(source)
        if not isinstance(result, dict) or result.get("status") != "ok":
            missing.append(source)
            continue
        try:
            codes = result.get("signals")
            if not isinstance(codes, list) or not all(
                isinstance(code, str) and code in SIGNALS for code in codes
            ):
                raise ValueError("Некорректные признаки анализатора.")
        except ValueError:
            logger.warning("Некорректные признаки у %s", source)
            missing.append(source)
            continue
        done.append(source)
        for code in codes:
            if code == "known_malicious" and source not in (
                    "metadata", "sha256"):
                confirmed = True
            group, weight, description = SIGNALS[code]
            weights[group] = max(weight, weights.get(group, 0))
            if description not in findings:
                findings.append(description)
    score = min(100, sum(weights.values()))
    if score >= THREAT:
        level = "Признаки угрозы"
    elif score >= SUSPICIOUS:
        level = "Подозрительно"
    elif missing or not done or findings:
        level = "Недостаточно данных"
    else:
        level = "Известных признаков не найдено"
    # В интерфейсе красный итог требует подтверждения, а зелёный — анализа
    # содержимого.
    verdict = level
    if level == "Признаки угрозы" and not confirmed:
        verdict = "Подозрительно"
    if level == "Известных признаков не найдено" and not any(
        key not in ("metadata", "sha256") for key in done
    ):
        verdict = "Недостаточно данных"
    total = len(expected)
    return {
        "level": level,
        "verdict": verdict,
        "score": score,
        "done": done,
        "missing": missing,
        "findings": findings,
        "coverage": len(done) / total if total else 0,
        "explanation": (
            f"Баллы: {score}/100. "
            f"Выполнено проверок: {len(done)} из {total}."
        ),
    }
