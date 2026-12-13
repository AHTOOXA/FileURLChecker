import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

project = "File & URL Checker"
author = "Антон, Владислав, Степан, Ярослав"
copyright = "2026, команда FileURLChecker"
extensions = ["sphinx.ext.autodoc"]
autodoc_typehints = "none"
autodoc_member_order = "bysource"
language = "ru"
html_theme = "alabaster"
exclude_patterns = ["html", "_build", "file-risk.md"]
