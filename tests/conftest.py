from unittest.mock import MagicMock

import pytest


@pytest.fixture(autouse=True)
def no_real_keys(monkeypatch):
    """Исключает реальные API-ключи из всех тестов.

    :param monkeypatch: Стандартная фикстура pytest.
    :type monkeypatch: pytest.MonkeyPatch
    :returns: None; ключи восстанавливаются после теста.
    :rtype: None
    """
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "")
    monkeypatch.setenv("URLHAUS_AUTH_KEY", "")
    monkeypatch.setattr(
        "socket.socket.connect",
        MagicMock(side_effect=AssertionError("Сеть запрещена в тестах")))
