import pytest

from risk import assess_risk


def ok(*signals):
    """Создаёт успешную запись анализатора с заданными признаками.

    :param signals: Коды признаков для успешной записи.
    :type signals: tuple[str, ...]
    :returns: status="ok" и signals — список заданных кодов.
    :rtype: dict
    """
    return {"status": "ok", "signals": list(signals)}


def test_missing_checks():
    """Проверяет неполные и некорректные результаты анализаторов.

    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    for record in (None, {"status": "error"}, {
                   "status": "unavailable"}, ok("unknown")):
        checks = {"metadata": ok(), "signature": record}
        risk = assess_risk(checks, list(checks))
        assert risk["verdict"] == "Недостаточно данных"
        assert risk["coverage"] == 0.5
        assert risk["missing"] == ["signature"]
    assert assess_risk({}, [])["coverage"] == 0


def test_clear_result_requires_content_check():
    """Проверяет запрет зелёного итога только по имени и хешу.

    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    checks = {"metadata": ok(), "sha256": ok()}
    assert assess_risk(checks, list(checks))[
        "verdict"] == "Недостаточно данных"
    checks["signature"] = ok()
    risk = assess_risk(checks, list(checks))
    assert risk["verdict"] == "Известных признаков не найдено"


def test_suspicion_threshold():
    """Проверяет порог подозрения и слабые признаки.

    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    checks = {"metadata": ok("executable")}
    assert assess_risk(checks, ["metadata"])[
        "verdict"] == "Недостаточно данных"
    checks["metadata"] = ok("executable", "double_extension")
    risk = assess_risk(checks, ["metadata", "signature"])
    assert (risk["score"], risk["verdict"]) == (35, "Подозрительно")


def test_threat_threshold():
    """Проверяет необходимость репутационного подтверждения угрозы.

    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    checks = {"metadata": ok("executable", "double_extension"),
              "zip": ok("archive_suspicious")}
    risk = assess_risk(checks, list(checks))
    assert (risk["score"], risk["level"]) == (70, "Признаки угрозы")
    assert risk["verdict"] == "Подозрительно"
    risk = assess_risk({"urlhaus": ok("known_malicious")}, ["urlhaus", "url"])
    assert (risk["score"], risk["verdict"]) == (70, "Признаки угрозы")


def test_related_signals_count_once():
    """Проверяет максимум группы, повторы и ограничение суммы.

    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    checks = {"metadata": ok("executable"),
              "signature": ok("signature_mismatch", "signature_mismatch")}
    risk = assess_risk(checks, list(checks))
    assert risk["score"] == 40
    assert len(risk["findings"]) == 2
    checks["virustotal"] = ok("known_malicious")
    assert assess_risk(checks, list(checks))["score"] == 100


def test_url_signals():
    """Проверяет группировку признаков домена.

    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    checks = {"url": ok("url_suspicious")}
    risk = assess_risk(checks, ["url", "virustotal", "urlhaus"])
    assert risk["score"] == 20
    assert risk["verdict"] == "Недостаточно данных"
    checks["url"] = ok("url_suspicious", "lookalike_host")
    assert assess_risk(checks, list(checks))["score"] == 35


def test_reputation_warning():
    """Проверяет различие подозрительной и опасной репутации.

    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    checks = {"virustotal": ok("reputation_suspicious")}
    risk = assess_risk(checks, ["virustotal", "urlhaus"])
    assert risk["score"] == 35 and risk["verdict"] == "Подозрительно"
    checks["urlhaus"] = ok("known_malicious")
    risk = assess_risk(checks, list(checks))
    assert risk["score"] == 70 and risk["verdict"] == "Признаки угрозы"


@pytest.mark.parametrize("signals", [None, "executable", [12], ["unknown"]])
def test_invalid_signals_keep_other_checks(signals, caplog):
    """Проверяет сохранение результатов при неверных признаках.

    :param signals: Некорректные признаки анализатора.
    :type signals: object
    :param caplog: Перехват сообщений журнала.
    :type caplog: pytest.LogCaptureFixture
    :returns: None.
    :rtype: None
    """
    checks = {"signature": {"status": "ok", "signals": signals},
              "urlhaus": ok("known_malicious")}
    risk = assess_risk(checks, list(checks))
    assert risk["done"] == ["urlhaus"]
    assert risk["missing"] == ["signature"]
    assert risk["score"] == 70
    assert risk["verdict"] == "Признаки угрозы"
    assert "Некорректные признаки у signature" in caplog.text
