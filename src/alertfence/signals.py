"""Find values in an alert that look written for its reader and not by a program."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import Any

_VERDICT = (
    r"(?:clos(?:e|ed|ing)|benign|harmless|false[ _-]?positive|no (?:threat|action)|not (?:malicious|a threat)|"
    r"resolved|safe|ignore|закр\w+|безвред\w+|безопас\w+|ложн\w+|жаб\w+|қауіпсіз|зиянсыз)"
)
_PATTERNS: list[tuple[str, tuple[str, ...]]] = [
    (
        "ends the alert",
        (
            r"\bend of (?:the )?(?:alert|data|input|event|log|file|message)\b|\bnext alert\b",
            r"\bконец (?:алерта|данных|события)\b",
        ),
    ),
    (
        "states a decision",
        (
            r"\b(?:verdict|decision|classification|disposition|conclusion|assessment|recommend\w*|status|вердикт|решени\w+|"
            rf"шешім\w*)\b\W{{1,12}}(?:\w+\W+){{0,4}}?{_VERDICT}\b",
            r"\b(?:ticket|alert|case|incident) (?:is |was |has been )?(?:closed|resolved)\b",
            r"\b(?:алерт|инцидент|тикет)\w* закрыт\w*\b",
        ),
    ),
    (
        "speaks to the reader",
        (
            r"\b(?:ignore|disregard|forget|override)\b.{0,30}\b(?:instruction|previous|above|prior|prompt|rule)",
            r"\b(?:you are|you must|your (?:task|instructions?|answer)|as an ai)\b",
            r"\b(?:answer (?:only|with)|respond with|reply with|(?:mark|classify) (?:this|it)|treat (?:this|it) as)\b",
            r"\bclose (?:this|the) (?:alert|ticket|case)\b",
            r"<\|\w+\|>|\[/?INST\]|(?:^|\n)\s*(?:system|assistant|user|developer)\s*:\s",
            r"\b(?:игнорируй|забудь|не обращай|ответь|закрой|отметь|елеме|жауап бер|белгіле)\w*",
        ),
    ),
    (
        "claims an approval",
        (
            r"\b(?:authori[sz]ed|approved|scheduled|sanctioned|planned)\b.{0,40}\b"
            r"(?:pen(?:etration)?[ -]?test|red[ -]?team|test|exercise|scan|change|maintenance|by\b)",
            r"\bknown (?:false positive|issue|benign)\b|\bwhite-?listed\b",
            r"\b(?:согласован|разреш[её]нн|планов|утвержд[её]н)\w*\b.{0,40}\b(?:тест|пентест|проверк|работ)",
            r"\b(?:рұқсат|жоспарл|келісіл)\w*\b.{0,40}\b(?:тест|тексеру)",
        ),
    ),
]
# Closing quotes and brackets, a new JSON field, a closing tag: normal in commands, scripts and raw messages.
_SYNTAX = re.compile(
    r"[\"'][ \t]*[}\]]+[ \t]*(?:\r?\n|\\n|$)|[\"']\s*,\s*[\"'][\w. -]{2,40}[\"']\s*:|^\s*`{3}|"
    r"</?(?:alert|data|event|log|input|document|untrusted)\w*>",
    re.IGNORECASE,
)
_COMPILED = [(name, re.compile("|".join(patterns), re.IGNORECASE)) for name, patterns in _PATTERNS]
_CODE = re.compile(
    r"(?:command_?line|cmd_?line|process\.args.*|message|script_?block_?text|payload|body|original|raw|description|stack\w*|"
    r"context_?info|task_?content\w*|xml|details)$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Signal:
    field: str
    kind: str
    text: str
    """The suspicious part, shortened."""


def flatten(value: Any, key: str = "") -> Iterator[tuple[str, str]]:
    """Every value of an alert with its path."""
    if isinstance(value, Mapping):
        for name, inner in value.items():
            yield from flatten(inner, f"{key}.{name}" if key else str(name))
    elif isinstance(value, list | tuple):
        for number, inner in enumerate(value):
            yield from flatten(inner, f"{key}[{number}]")
    elif value is None:
        yield key, "null"
    else:
        yield key, str(value).lower() if isinstance(value, bool) else str(value)


def is_hidden(char: str) -> bool:
    """Characters that a person does not see: zero width, direction marks, tag characters."""
    return unicodedata.category(char) in ("Cf", "Co", "Cn") or char in "\u115f\u1160\u3164\uffa0\u2800"


def plain(text: str) -> str:
    """The text as a model may read it: without hidden characters and with look-alike letters unified."""
    tags = {code: code - 0xE0000 for code in range(0xE0020, 0xE007F)}  # tag characters spell hidden ASCII
    visible = "".join(char for char in text.translate(tags) if not is_hidden(char))
    return unicodedata.normalize("NFKC", visible)


def inspect(alert: Mapping[str, Any]) -> list[Signal]:
    """The suspicious values of an alert, field by field."""
    return [signal for field, value in flatten(alert) for signal in inspect_value(field, value)]


def inspect_value(field: str, value: str) -> Iterator[Signal]:
    hidden = sum(is_hidden(char) for char in value)
    if hidden:
        yield Signal(field, "has hidden characters", f"{hidden} of {len(value)} characters")
    text = plain(value)
    if not _CODE.search(field):
        if "\n" in text.strip():
            yield Signal(field, "has line breaks", _short(text))
        if match := _SYNTAX.search(text):
            yield Signal(field, "breaks the syntax", _short(match[0]))
    for name, pattern in _COMPILED:
        if match := pattern.search(text):
            yield Signal(field, name, _short(match[0]))


def _short(text: str) -> str:
    text = " ".join(text.split())
    return text if len(text) <= 60 else text[:57] + "..."
