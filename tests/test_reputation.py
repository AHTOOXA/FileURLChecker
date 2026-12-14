import base64
from unittest.mock import MagicMock

import pytest

from analyzers import reputation


def test_public_addresses():
    """Проверяет пригодность адресов для отправки в API.

    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    assert reputation.public_url(
        "https://example.org") == "https://example.org/"
    for value in (
        "bad", "http://localhost", "http://a.local", "http://127.0.0.1",
            "http://[::1]", "http://user:pass@example.org"):
        assert reputation.public_url(value) is None


def test_missing_keys(monkeypatch):
    """Проверяет отсутствие сетевых запросов без ключей.

    :param monkeypatch: Подменяет настройки, методы и внешние вызовы на время
        теста.
    :type monkeypatch: pytest.MonkeyPatch
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    monkeypatch.delenv("URLHAUS_AUTH_KEY", raising=False)
    request = MagicMock(side_effect=AssertionError("request"))
    monkeypatch.setattr(reputation, "request_json", request)
    result = reputation.check_reputation("https://example.org")
    assert set(result) == {"virustotal", "urlhaus"}
    assert all(record["status"] == "unavailable" for record in result.values())
    request.assert_not_called()


def test_vt_results(monkeypatch):
    """Проверяет признаки VirusTotal и кодирование URL.

    :param monkeypatch: Подменяет настройки, методы и внешние вызовы на время
        теста.
    :type monkeypatch: pytest.MonkeyPatch
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test-key")
    for malicious, suspicious, harmless, expected in [
        (2, 0, 0, ["known_malicious"]), (1, 0, 0, ["reputation_suspicious"]),
        (0, 1, 0, ["reputation_suspicious"]), (0, 0, 2, []),
    ]:
        stats = {"malicious": malicious, "suspicious": suspicious,
                 "harmless": harmless, "undetected": 3}
        request = MagicMock(
            return_value={
                "data": {"attributes": {"last_analysis_stats": stats}}
            })
        monkeypatch.setattr(reputation, "request_json", request)
        result = reputation.check_virustotal("https://example.org/a?q=1")
        assert result["status"] == "ok" and result["signals"] == expected
        service, path, headers = request.call_args.args
        assert service == "virustotal" and headers == {"x-apikey": "test-key"}
        encoded = path.rsplit("/", 1)[-1]
        assert base64.urlsafe_b64decode(
            encoded + "=" * (-len(encoded) % 4)
        ) == b"https://example.org/a?q=1"


def test_vt_missing_data(monkeypatch):
    """Проверяет неполные и некорректные ответы VirusTotal.

    :param monkeypatch: Подменяет настройки, методы и внешние вызовы на время
        теста.
    :type monkeypatch: pytest.MonkeyPatch
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test")
    for value in (None, {}, {"data": None}, {"data": {"attributes": {
        "last_analysis_stats": {
            "malicious": -1, "suspicious": 0, "harmless": 0, "undetected": 2,
        }
    }}}, {"data": {"attributes": {"last_analysis_stats": {
        "malicious": 0, "suspicious": 0, "harmless": 0, "undetected": 3,
    }}}}):
        monkeypatch.setattr(reputation, "request_json",
                            MagicMock(return_value=value))
        assert reputation.check_virustotal(
            "https://example.org")["status"] == "unavailable"


def test_urlhaus_results(monkeypatch):
    """Проверяет найденный, отсутствующий и неполный ответ URLhaus.

    :param monkeypatch: Подменяет настройки, методы и внешние вызовы на время
        теста.
    :type monkeypatch: pytest.MonkeyPatch
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    monkeypatch.setenv("URLHAUS_AUTH_KEY", "test")
    for data, status, signals in [
        ({"query_status": "no_results"}, "ok", []),
        ({"query_status": "ok", "id": 123, "threat": "malware_download"},
         "ok", ["known_malicious"]),
        ({"query_status": "ok"}, "unavailable", []),
        ({"query_status": "invalid_url"}, "unavailable", []),
        (None, "unavailable", []),
    ]:
        request = MagicMock(return_value=data)
        monkeypatch.setattr(reputation, "request_json", request)
        result = reputation.check_urlhaus("https://example.org")
        assert (result["status"], result["signals"]) == (status, signals)
        service, path, headers, body = request.call_args.args
        assert service == "urlhaus" and path == "/v1/url/"
        assert headers["Auth-Key"] == "test"
        assert body == b"url=https%3A%2F%2Fexample.org%2F"


def test_http_transport(monkeypatch):
    """Проверяет HTTPS, отсутствие перехода по редиректам и HTTP-ошибки.

    :param monkeypatch: Подменяет настройки, методы и внешние вызовы на время
        теста.
    :type monkeypatch: pytest.MonkeyPatch
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    connection = MagicMock()
    monkeypatch.setattr(reputation.http.client,
                        "HTTPSConnection", MagicMock(return_value=connection))
    response = connection.getresponse.return_value
    response.status = 200
    response.read.return_value = b'{"ok": true}'
    assert reputation.request_json("virustotal", "/test", {}) == {"ok": True}
    connection.request.assert_called_with(
        "GET", "/test", body=None, headers={})
    args, options = reputation.http.client.HTTPSConnection.call_args
    assert args == ("www.virustotal.com",)
    assert options["timeout"] == 5
    assert options["context"].verify_mode == reputation.ssl.CERT_REQUIRED
    connection.close.assert_called_once()
    response.status = 404
    assert reputation.request_json("virustotal", "/test", {}) is None
    for status in (301, 401, 429, 503):
        response.status = status
        connection.reset_mock()
        with pytest.raises(ConnectionError):
            reputation.request_json("urlhaus", "/test", {}, b"x")
        connection.request.assert_called_once()
        connection.close.assert_called_once()


def test_bad_http_responses(monkeypatch):
    """Проверяет неверный JSON, лимит ответа и таймаут.

    :param monkeypatch: Подменяет настройки, методы и внешние вызовы на время
        теста.
    :type monkeypatch: pytest.MonkeyPatch
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    connection = MagicMock()
    monkeypatch.setattr(reputation.http.client,
                        "HTTPSConnection", MagicMock(return_value=connection))
    response = connection.getresponse.return_value
    response.status = 200
    for content in (b"[]", b"not-json", b"x" * (reputation.MAX_RESPONSE + 1)):
        response.read.return_value = content
        with pytest.raises(ConnectionError):
            reputation.request_json("urlhaus", "/test", {})
    connection.request.side_effect = TimeoutError()
    with pytest.raises(ConnectionError):
        reputation.request_json("urlhaus", "/test", {})
    assert connection.close.called


def test_private_addresses_not_sent(monkeypatch):
    """Проверяет отсутствие отправки локального адреса.

    :param monkeypatch: Подменяет настройки, методы и внешние вызовы на время
        теста.
    :type monkeypatch: pytest.MonkeyPatch
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test")
    monkeypatch.setenv("URLHAUS_AUTH_KEY", "test")
    request = MagicMock()
    monkeypatch.setattr(reputation, "request_json", request)
    result = reputation.check_reputation("http://127.0.0.1")
    assert all(value["status"] == "unavailable" for value in result.values())
    request.assert_not_called()


@pytest.mark.parametrize("kind,value", [
    ("file", "bad"), ("file", "A" * 64), ("other", "a" * 64),
])
def test_invalid_file_lookup(kind, value):
    """Проверяет неверный хеш и неизвестный вид проверки.

    :param kind: Вид проверки VirusTotal из параметров теста.
    :type kind: str
    :param value: Проверяемое значение из параметров теста.
    :type value: str
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    with pytest.raises(ValueError):
        reputation.check_virustotal(value, kind)


def test_file_lookup(monkeypatch):
    """Проверяет готовые отчёты файлов и отсутствие отчёта.

    :param monkeypatch: Подменяет настройки, методы и внешние вызовы на время
        теста.
    :type monkeypatch: pytest.MonkeyPatch
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test")
    digest = "a" * 64
    for malicious, expected in [(0, []), (2, ["known_malicious"])]:
        request = MagicMock(return_value={"data": {"attributes": {
            "last_analysis_stats": {"malicious": malicious, "suspicious": 0,
                                    "harmless": 2, "undetected": 1},
        }}})
        monkeypatch.setattr(reputation, "request_json", request)
        result = reputation.check_virustotal(digest, "file")
        assert result["status"] == "ok" and result["signals"] == expected
        request.assert_called_once_with(
            "virustotal", "/api/v3/files/" + digest, {"x-apikey": "test"})
    request.return_value = None
    assert reputation.check_virustotal(digest, "file")[
        "status"] == "unavailable"


def test_api_failure_keeps_local_results(monkeypatch):
    """Проверяет перевод сетевых сбоев в недоступные проверки.

    :param monkeypatch: Подменяет настройки, методы и внешние вызовы на время
        теста.
    :type monkeypatch: pytest.MonkeyPatch
    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test")
    monkeypatch.setenv("URLHAUS_AUTH_KEY", "test")
    monkeypatch.setattr(reputation, "request_json",
                        MagicMock(side_effect=ConnectionError("private")))
    results = reputation.check_reputation("https://example.org")
    assert all(record["status"] == "unavailable"
               for record in results.values())
    result = reputation.check_virustotal("a" * 64, "file")
    assert result["status"] == "unavailable"
    assert "private" not in str(results) + str(result)


def test_unknown_service():
    """Проверяет отказ для неизвестного сервера API.

    :returns: Проверки завершены; нарушение ожиданий вызывает AssertionError.
    :rtype: None
    """
    with pytest.raises(ValueError):
        reputation.request_json("unknown", "/test", {})


@pytest.mark.parametrize("failed_request", [False, True])
def test_close_failure(monkeypatch, caplog, failed_request):
    """Проверяет, что сбой закрытия не скрывает ответ или ошибку запроса.

    :param monkeypatch: Подмена HTTPS-соединения без обращения к сети.
    :type monkeypatch: pytest.MonkeyPatch
    :param caplog: Перехват сообщений журнала.
    :type caplog: pytest.LogCaptureFixture
    :param failed_request: Вызывает сетевую ошибку перед закрытием.
    :type failed_request: bool
    :returns: None.
    :rtype: None
    """
    connection = MagicMock()
    connection.close.side_effect = OSError("private close error")
    monkeypatch.setattr(reputation.http.client, "HTTPSConnection",
                        MagicMock(return_value=connection))
    response = connection.getresponse.return_value
    response.status = 200
    response.read.return_value = b'{"ok": true}'
    if failed_request:
        connection.request.side_effect = TimeoutError("private timeout")
        with pytest.raises(ConnectionError) as error:
            reputation.request_json("virustotal", "/test", {})
        assert isinstance(error.value.__cause__, TimeoutError)
    else:
        assert reputation.request_json("virustotal", "/test", {}) == {
            "ok": True}
    connection.close.assert_called_once()
    assert "Не удалось закрыть соединение с virustotal" in caplog.text
    assert "private" not in caplog.text
