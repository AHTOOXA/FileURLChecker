import pytest

from analyzers.url_analysis import analyze_url, levenshtein, normalize_url


def test_normalization():
    """Проверяет нормализацию и неверные URL."""
    assert normalize_url(
        "HTTPS://Example.COM:443/a?q=1#part") == "https://example.com/a?q=1"
    assert normalize_url("http://example.org:80") == "http://example.org/"
    assert normalize_url("http://[::1]:8080/a") == "http://[::1]:8080/a"
    assert normalize_url(
        "https://пример.рф") == "https://xn--e1afmkfd.xn--p1ai/"

    for value in (
            None, "", "word", "ftp://example.org", "https://", "https://a b",
                  "https://a\\b", "http://x:", "http://x:70000", "http://x:0",
                  "http://[::1]junk", "http://[v1.a]", "http://999.0.0.1",
                  "https://a..b", "https://-a.ru", "https://xn--.ru",
                  "https://x/" + "a" * 2048):
        with pytest.raises((ValueError, UnicodeError)):
            normalize_url(value)
        with pytest.raises((ValueError, UnicodeError)):
            analyze_url(value)


def test_levenshtein():
    """Проверяет пустые, равные и различающиеся строки."""
    assert levenshtein("", "") == 0
    assert levenshtein("", "abc") == 3
    assert levenshtein("same", "same") == 0
    assert levenshtein("kitten", "sitting") == 3
    for first, second in [("abc", "ab"), ("cat", "cut"), ("кот", "коты")]:
        assert levenshtein(first, second) == levenshtein(second, first) == 1


def test_url_signals():
    """Сравнивает обычные и подозрительные ссылки."""
    for url in ("https://google.com", "https://www.google.com",
                "https://hse.ru"):
        result = analyze_url(url)
        assert result["status"] == "ok" and result["signals"] == []
        assert result["similar_domains"] == []

    for url in ("https://gooogle.com", "https://login.gooogle.com",
                "https://google.com.evil.org", "https://раypal.com"):
        result = analyze_url(url)
        assert "lookalike_host" in result["signals"], url
        assert result["similar_domains"]

    for url in ("https://user:pass@example.org", "http://192.168.1.1",
                "https://example.org:8080"):
        result = analyze_url(url)
        assert result["signals"] == ["url_suspicious"]
        assert "pass" not in str(result["details"])


def test_no_network(monkeypatch):
    """Проверяет отсутствие сети при локальном анализе URL."""
    def forbidden(*args, **kwargs):
        """Запрещает сеть в локальном анализе."""
        raise AssertionError("Сеть недопустима в локальном анализе")
    monkeypatch.setattr("socket.getaddrinfo", forbidden)
    monkeypatch.setattr("socket.socket.connect", forbidden)
    result = analyze_url("https://this-domain-does-not-exist-123456.com")
    assert result["status"] == "ok"
    assert "Существование сайта не проверялось" in result["details"][-1]
