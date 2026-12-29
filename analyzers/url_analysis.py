import ipaddress
import logging
from urllib.parse import urlsplit, urlunsplit

logger = logging.getLogger(__name__)
MAX_URL_LENGTH = 2048
MAX_DOMAIN_LENGTH = 253
MAX_LABEL_LENGTH = 63
KNOWN_DOMAINS = (
    "google.com", "yandex.ru", "gosuslugi.ru", "sberbank.ru",
    "hse.ru", "github.com", "telegram.org", "paypal.com",
)
SIMILAR_CHARS = str.maketrans("аеорсухікмт", "aeopcyxikmt")


def normalize_url(value: str) -> str:
    """Нормализует value. Возвращает URL или вызывает ValueError при ошибке.

    :param value: Исходная ссылка HTTP или HTTPS, не длиннее 2048 символов.
    :type value: str
    :returns: URL с нормализованным доменом и портом, без фрагмента.
    :rtype: str
    :raises ValueError: При неверной структуре, порте или IP-адресе.
    :raises UnicodeError: Если домен нельзя преобразовать в IDNA.
    """
    if not isinstance(value, str) or not value or len(value) > MAX_URL_LENGTH:
        raise ValueError("Некорректная длина ссылки.")
    for char in value:
        if char.isspace() or not char.isprintable() or char == "\\":
            raise ValueError("Недопустимый символ в ссылке.")
    parts = urlsplit(value)
    host = parts.hostname
    if parts.scheme not in ("http", "https") or not host:
        raise ValueError("Нужна ссылка с http:// или https://.")
    authority = parts.netloc.rsplit("@", 1)[-1].lower()
    if authority.endswith(":") or parts.port == 0:
        raise ValueError("Некорректный порт.")
    if authority.startswith("["):
        ipaddress.IPv6Address(host)
        if "%" in host or not (
            authority == f"[{host}]" or authority.startswith(f"[{host}]:")
        ):
            raise ValueError("Некорректный IPv6.")
        host = f"[{host}]"
    else:
        host = host.removesuffix(".").encode("idna").decode("ascii").lower()
        host.encode("ascii").decode("idna")
        if len(host) > MAX_DOMAIN_LENGTH:
            raise ValueError("Слишком длинный домен.")
        if all(char in "0123456789." for char in host):
            ipaddress.IPv4Address(host)
        for label in host.split("."):
            if (not 1 <= len(label) <= MAX_LABEL_LENGTH
                    or label.strip("-") != label):
                raise ValueError("Некорректный домен.")
            if not label.replace("-", "").isalnum():
                raise ValueError("Некорректный домен.")
    port = parts.port
    if port and (parts.scheme, port) not in (("http", 80), ("https", 443)):
        host += f":{port}"
    if parts.username is not None:
        host = parts.netloc.rsplit("@", 1)[0] + "@" + host
    return urlunsplit((parts.scheme, host, parts.path or "/", parts.query, ""))


#  начало заимствованного кода (номер 1)
def levenshtein(first: str, second: str) -> int:
    """Возвращает минимум вставок, удалений и замен между first и second.

    :param first: Первая строка.
    :type first: str
    :param second: Вторая строка.
    :type second: str
    :returns: Минимальное число вставок, удалений и замен; 0 для равных строк.
    :rtype: int
    """
    previous = list(range(len(second) + 1))
    for row, first_char in enumerate(first, 1):
        current = [row]
        for column, second_char in enumerate(second, 1):
            replacement = previous[column - 1] + (first_char != second_char)
            current.append(
                min(current[-1] + 1, previous[column] + 1, replacement))
        previous = current
    return previous[-1]
#  конец заимствованного кода (номер 1)


def analyze_url(value: str) -> dict:
    """Анализирует структуру и домен URL без обращения к сайту.

    :param value: Исходная ссылка; сетевые обращения не выполняются.
    :type value: str
    :returns: status="ok"; signals — коды; normalized_url — полный адрес;
        host — ASCII-домен/IP; unicode_host — отображаемый домен;
        similar_domains — похожие известные домены; details — пояснения.
    :rtype: dict
    :raises ValueError: Если ссылка некорректна.
    :raises UnicodeError: Если домен нельзя преобразовать в IDNA.
    """
    normalized = normalize_url(value)
    result = {"status": "ok", "signals": [], "details": []}
    parts = urlsplit(normalized)
    host = parts.hostname
    unicode_host = host
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
        unicode_host = host.encode("ascii").decode("idna")
    hints = []
    if parts.username is not None:
        hints.append("В ссылке есть данные входа")
    if is_ip:
        hints.append("Адрес задан IP вместо домена")
    if parts.port is not None:
        hints.append("Нестандартный порт")
    matches = []
    trusted = any(host == known or host.endswith("." + known)
                  for known in KNOWN_DOMAINS)
    if not trusted and not is_ip:
        visual_host = unicode_host.translate(SIMILAR_CHARS)
        for known in KNOWN_DOMAINS:
            candidate = ".".join(visual_host.split(".")
                                 [-len(known.split(".")):])
            distance = levenshtein(candidate, known)
            if distance <= 1 or known in host:
                matches.append(known)
    if matches:
        result["signals"].append("lookalike_host")
    if hints:
        result["signals"].append("url_suspicious")
    result["status"] = "ok"
    result["normalized_url"] = normalized
    result["host"] = host
    result["unicode_host"] = unicode_host
    result["similar_domains"] = matches
    result["details"] = [
        f"Домен: {unicode_host}; нормализован: {host}",
        "Похожие домены: " + (", ".join(matches)
                              or "не найдены в списке сравнения"),
        "; ".join(
            hints) or (
                "Структура корректна. Существование сайта не проверялось."
        ),
    ]
    logger.info("Локальная проверка URL завершена")
    return result
