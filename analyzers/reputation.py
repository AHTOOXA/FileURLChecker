import base64
import http.client
import ipaddress
import json
import logging
import os
import ssl
from urllib.parse import urlencode, urlsplit

import certifi

from analyzers.url_analysis import normalize_url

logger = logging.getLogger(__name__)
SERVERS = {"virustotal": "www.virustotal.com",
           "urlhaus": "urlhaus-api.abuse.ch"}
TIMEOUT = 5
MAX_RESPONSE = 256 * 1024


def request_json(service: str, path: str, headers: dict,
                 data: bytes | None = None):
    """Запрашивает JSON только у разрешённого сервиса.

    :param service: virustotal или urlhaus; сервер выбирается из SERVERS.
    :type service: str
    :param path: Путь API на выбранном сервере.
    :type path: str
    :param headers: HTTP-заголовки, включая ключ сервиса.
    :type headers: dict
    :param data: Тело POST; None означает GET.
    :type data: bytes | None
    :returns: JSON-словарь; None при HTTP 404 (готового отчёта нет).
    :rtype: dict | None
    :raises ValueError: Если имя сервиса неизвестно.
    :raises ConnectionError: При сбое сети, HTTP, JSON или превышении лимита
        ответа.
    """
    if service not in SERVERS:
        raise ValueError("Неизвестный сервис репутации.")
    connection = None
    try:
        context = ssl.create_default_context(cafile=certifi.where())
        connection = http.client.HTTPSConnection(
            SERVERS[service], timeout=TIMEOUT, context=context
        )
        method = "POST" if data is not None else "GET"
        connection.request(method, path, body=data, headers=headers)
        response = connection.getresponse()
        if response.status == 404:
            return None
        if response.status != 200:
            raise ConnectionError(f"Сервис ответил HTTP {response.status}.")
        body = response.read(MAX_RESPONSE + 1)
        if len(body) > MAX_RESPONSE:
            raise ValueError("Ответ сервиса слишком большой.")
        result = json.loads(body)
        if not isinstance(result, dict):
            raise ValueError("Ожидался JSON-словарь.")
        return result
    except (OSError, http.client.HTTPException, ValueError) as exc:
        raise ConnectionError("Не удалось получить ответ сервиса.") from exc
    finally:
        if connection is not None:
            try:
                connection.close()
            except OSError:
                logger.warning("Не удалось закрыть соединение с %s", service)


def public_url(value: str) -> str | None:
    """Проверяет допустимость отправки URL в API.

    :param value: Адрес для проверки допустимости отправки в API.
    :type value: str
    :returns: Нормализованный URL или None для неподходящего адреса.
        DNS не запрашивается; сайт не открывается.
    :rtype: str | None
    """
    try:
        normalized = normalize_url(value)
        parts = urlsplit(normalized)
        if parts.username is not None:
            return None
        host = parts.hostname
        try:
            if not ipaddress.ip_address(host).is_global:
                return None
        except ValueError:
            if "." not in host or host.endswith(
                    (".localhost", ".local", ".internal")):
                return None
        return normalized
    except (ValueError, UnicodeError):
        return None


def check_virustotal(value: str, kind: str = "url") -> dict:
    """Ищет готовый отчёт VirusTotal по URL или хешу файла.

    :param value: URL или SHA-256 из 64 строчных шестнадцатеричных символов.
    :type value: str
    :param kind: url для адреса; file для поиска файла по SHA-256.
    :type kind: str
    :returns: status — ok/unavailable; signals — коды репутации; details —
        пояснения. Отсутствие отчёта и сбой API означают unavailable.
        Файл не загружается; новая проверка URL не запускается.
    :rtype: dict
    :raises ValueError: Если kind или SHA-256 некорректны.
    """
    result = {"status": "unavailable", "signals": [], "details": []}
    key = os.getenv("VIRUSTOTAL_API_KEY")
    if kind == "url":
        url = public_url(value)
        identifier = None
        if url:
            identifier = base64.urlsafe_b64encode(url.encode()).decode()
            identifier = identifier.rstrip("=")
        endpoint = "urls"
    elif kind == "file":
        if (not isinstance(value, str) or len(value) != 64
                or any(char not in "0123456789abcdef" for char in value)):
            raise ValueError("Некорректный SHA-256.")
        identifier = value
        endpoint = "files"
    else:
        raise ValueError("Неизвестный вид проверки VirusTotal.")
    if not key or identifier is None:
        result["details"] = [
            "Не проверено: нет ключа или адрес не подходит для отправки."]
        return result
    try:
        data = request_json("virustotal", f"/api/v3/{endpoint}/{identifier}",
                            {"x-apikey": key})
    except ConnectionError:
        logger.warning("VirusTotal недоступен")
        return result
    if not data:
        return result
    try:
        attributes = data["data"]["attributes"]
        stats = attributes["last_analysis_stats"]
        counts = [stats[name]
                  for name in (
                      "malicious", "suspicious", "harmless", "undetected"
        )]
        if not all(type(count) is int and count >= 0 for count in counts):
            raise ValueError("Некорректные счётчики в отчёте VirusTotal.")
        malicious, suspicious, harmless, undetected = counts
        if sum(counts) == 0:
            return result
    except (KeyError, TypeError, ValueError):
        logger.warning("Некорректный формат отчёта VirusTotal")
        return result
    if malicious >= 2:
        result["signals"] = ["known_malicious"]
    elif malicious or suspicious:
        result["signals"] = ["reputation_suspicious"]
    elif harmless == 0:
        return result
    result["status"] = "ok"
    result["details"] = [
        f"Опасные отметки: {malicious}; подозрительные: {suspicious}",
        f"Без отметок угроз: {harmless}; без заключения: {undetected}",
        "Использован сохранённый отчёт VirusTotal. "
        "Новая проверка не запускалась.",
    ]
    return result


def check_urlhaus(value: str) -> dict:
    """Ищет URL в базе URLhaus.

    :param value: URL для поиска в базе, без открытия самого сайта.
    :type value: str
    :returns: status — ok/unavailable; signals — коды; details — пояснения.
        Отсутствие записи не подтверждает безопасность.
    :rtype: dict
    """
    result = {"status": "unavailable", "signals": [], "details": []}
    key = os.getenv("URLHAUS_AUTH_KEY")
    url = public_url(value)
    if not key or url is None:
        result["details"] = [
            "Не проверено: нет ключа или адрес не подходит для отправки."]
        return result
    headers = {"Auth-Key": key,
               "Content-Type": "application/x-www-form-urlencoded"}
    try:
        data = request_json("urlhaus", "/v1/url/", headers,
                            urlencode({"url": url}).encode())
    except ConnectionError:
        logger.warning("URLhaus недоступен")
        return result
    if not data:
        return result
    if data.get("query_status") == "no_results":
        result["status"] = "ok"
        result["details"] = [
            "Адрес не найден в базе URLhaus. Безопасность не подтверждена."]
    elif (data.get("query_status") == "ok"
          and data.get("threat") == "malware_download"
          and data.get("id") is not None):
        result["status"] = "ok"
        result["signals"] = ["known_malicious"]
        result["details"] = [
            "URLhaus содержит запись о распространении вредоносных файлов."]
    return result


def check_reputation(value: str) -> dict:
    """Собирает результаты VirusTotal и URLhaus.

    :param value: Проверяемый URL.
    :type value: str
    :returns: Поля virustotal и urlhaus: записи со status, signals и details.
    :rtype: dict
    """
    return {"virustotal": check_virustotal(
        value), "urlhaus": check_urlhaus(value)}
