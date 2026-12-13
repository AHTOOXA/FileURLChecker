from risk import assess_risk


def ok(*signals):
    return {"status": "ok", "signals": list(signals)}


def test_missing_checks():
    for record in (None, {"status": "error"}, {
                   "status": "unavailable"}, ok("unknown")):
        checks = {"metadata": ok(), "signature": record}
        risk = assess_risk(checks, list(checks))
        assert risk["verdict"] == "Недостаточно данных"
        assert risk["coverage"] == 0.5
        assert risk["missing"] == ["signature"]
    assert assess_risk({}, [])["coverage"] == 0


def test_clear_result_requires_content_check():
    checks = {"metadata": ok(), "sha256": ok()}
    assert assess_risk(checks, list(checks))[
        "verdict"] == "Недостаточно данных"
    checks["signature"] = ok()
    risk = assess_risk(checks, list(checks))
    assert risk["verdict"] == "Известных признаков не найдено"


def test_suspicion_threshold():
    checks = {"metadata": ok("executable")}
    assert assess_risk(checks, ["metadata"])[
        "verdict"] == "Недостаточно данных"
    checks["metadata"] = ok("executable", "double_extension")
    risk = assess_risk(checks, ["metadata", "signature"])
    assert (risk["score"], risk["verdict"]) == (35, "Подозрительно")


def test_threat_threshold():
    checks = {"metadata": ok("executable", "double_extension"),
              "zip": ok("archive_suspicious")}
    risk = assess_risk(checks, list(checks))
    assert (risk["score"], risk["level"]) == (70, "Признаки угрозы")
    assert risk["verdict"] == "Подозрительно"
    risk = assess_risk({"urlhaus": ok("known_malicious")}, ["urlhaus", "url"])
    assert (risk["score"], risk["verdict"]) == (70, "Признаки угрозы")


def test_related_signals_count_once():
    checks = {"metadata": ok("executable"),
              "signature": ok("signature_mismatch", "signature_mismatch")}
    risk = assess_risk(checks, list(checks))
    assert risk["score"] == 40
    assert len(risk["findings"]) == 2
    checks["virustotal"] = ok("known_malicious")
    assert assess_risk(checks, list(checks))["score"] == 100


def test_url_signals():
    checks = {"url": ok("url_suspicious")}
    risk = assess_risk(checks, ["url", "virustotal", "urlhaus"])
    assert risk["score"] == 20
    assert risk["verdict"] == "Недостаточно данных"
    checks["url"] = ok("url_suspicious", "lookalike_host")
    assert assess_risk(checks, list(checks))["score"] == 35


def test_reputation_warning():
    checks = {"virustotal": ok("reputation_suspicious")}
    risk = assess_risk(checks, ["virustotal", "urlhaus"])
    assert risk["score"] == 35 and risk["verdict"] == "Подозрительно"
    checks["urlhaus"] = ok("known_malicious")
    risk = assess_risk(checks, list(checks))
    assert risk["score"] == 70 and risk["verdict"] == "Признаки угрозы"
