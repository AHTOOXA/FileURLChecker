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
    """По service, path, headers и data возвращает JSON-словарь или None."""
    context = ssl.create_default_context(cafile=certifi.where())
    connection = http.client.HTTPSConnection(
        SERVERS[service], timeout=TIMEOUT, context=context
    )
    try:
        method = "POST" if data is not None else "GET"
        connection.request(method, path, body=data, headers=headers)
        response = connection.getresponse()
        if response.status != 200:
            logger.warning("Сервис %s ответил HTTP %s",
                           service, response.status)
            return None
        body = response.read(MAX_RESPONSE + 1)
        if len(body) > MAX_RESPONSE:
            return None
        result = json.loads(body)
        return result if isinstance(result, dict) else None
    except (OSError, http.client.HTTPException, ValueError) as exc:
        logger.warning("Ошибка обращения к %s (%s)",
                       service, type(exc).__name__)
        return None
    finally:
        connection.close()


def public_url(value: str) -> str | None:
    """По value возвращает URL для внешней проверки или None при отказе."""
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


def check_virustotal(value: str) -> dict:
    """По URL value возвращает статус и признаки из отчёта VirusTotal."""
    result = {"status": "unavailable", "signals": [], "details": []}
    key = os.getenv("VIRUSTOTAL_API_KEY")
    url = public_url(value)
    if not key or url is None:
        result["details"] = [
            "Не проверено: нет ключа или адрес не подходит для отправки."]
        return result
    identifier = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    data = request_json("virustotal", "/api/v3/urls/" +
                        identifier, {"x-apikey": key})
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
            return result
        malicious, suspicious, harmless, undetected = counts
        if sum(counts) == 0:
            return result
    except (KeyError, TypeError):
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
    """По URL value возвращает статус и признаки из базы URLhaus."""
    result = {"status": "unavailable", "signals": [], "details": []}
    key = os.getenv("URLHAUS_AUTH_KEY")
    url = public_url(value)
    if not key or url is None:
        result["details"] = [
            "Не проверено: нет ключа или адрес не подходит для отправки."]
        return result
    headers = {"Auth-Key": key,
               "Content-Type": "application/x-www-form-urlencoded"}
    data = request_json("urlhaus", "/v1/url/", headers,
                        urlencode({"url": url}).encode())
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
    """По URL value возвращает словарь с записями VirusTotal и URLhaus."""
    return {"virustotal": check_virustotal(
        value), "urlhaus": check_urlhaus(value)}
