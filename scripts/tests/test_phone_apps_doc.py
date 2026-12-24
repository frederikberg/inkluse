"""
Every screen text docs/phone-apps.md quotes is a text one of the apps shows.

The page sets the words on a screen in italics and the notification titles in bold in its table.
Each italic quote must stand in a string literal of one of the apps or in spec/phone-states.json,
and each title in the table, so that a changed label in an app fails here until the page follows.
"""

import json
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
PAGE = ROOT / "docs/phone-apps.md"

# The page's word for its own convention, and Android's setting it names.
NOT_INKLUSE = {"italics", "Pause app activity if unused"}


def flat(text: str) -> str:
    """Text with every run of whitespace as one space."""
    return re.sub(r"\s+", " ", text).strip()


def strings(value: Any) -> Iterator[str]:
    """Every string anywhere in a JSON value."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)


def app_texts() -> list[str]:
    """The string literals of both apps and the table's strings, unescaped as the apps show them."""
    found: list[str] = []
    for app in ("apps/ios", "apps/android"):
        for path in sorted((ROOT / app).rglob("*")):
            if path.suffix not in {".swift", ".kt"} or "/build/" in str(path):
                continue
            source = path.read_text()
            found += re.findall(r'"""(.*?)"""', source, re.DOTALL)
            found += re.findall(
                r'"((?:[^"\\\n]|\\.)*)"', re.sub(r'""".*?"""', "", source, flags=re.DOTALL)
            )
    found += strings(json.loads((ROOT / "spec/phone-states.json").read_text()))
    for escaped, shown in (("\\'", "'"), ('\\"', '"'), ("\\u2026", "…"), ("\\u{2026}", "…")):
        found = [text.replace(escaped, shown) for text in found]
    return [flat(text) for text in found]


def italics(page: str) -> set[str]:
    """Every `*quote*` of the page, outside code, that is not bold."""
    prose = re.sub(r"```.*?```|`[^`\n]*`", "", page, flags=re.DOTALL)
    return {
        flat(found)
        for found in re.findall(
            r"(?<![*\w])\*(?![*\s])(.+?)(?<![*\s])\*(?![*\w])", prose, re.DOTALL
        )
    }


def titles(page: str) -> set[str]:
    """The bold first cell of each row of the notification table."""
    return {flat(found) for found in re.findall(r"^\| \*\*(.+?)\*\*", page, re.MULTILINE)}


def test_every_quoted_screen_text_is_in_an_app() -> None:
    page = PAGE.read_text()
    shown = app_texts()
    quotes = italics(page) - NOT_INKLUSE
    assert quotes, "the page's italics were not found"
    missing = sorted(quote for quote in quotes if not any(quote in text for text in shown))
    assert not missing, f"docs/phone-apps.md quotes text no app shows: {missing}"


def test_every_notification_title_is_in_the_table() -> None:
    table = json.loads((ROOT / "spec/phone-states.json").read_text())
    known = {flat(title) for title in strings(table)}
    found = titles(PAGE.read_text())
    missing = sorted(found - known)
    assert not missing, f"docs/phone-apps.md names notifications the table does not: {missing}"
