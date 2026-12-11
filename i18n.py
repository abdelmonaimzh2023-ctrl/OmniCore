#!/usr/bin/env python3
"""i18n.py — Minimal internationalization helper for OmniCore.

Provides a tiny translation registry with set_strings / t /
available_languages / set_language so that core_engine.py can
optionally use it instead of its built-in EN_DICT / RU_DICT fallback.
"""

from __future__ import annotations

from typing import Dict, Optional

_strings: Dict[str, Dict[str, str]] = {}
_current_language: str = "en"


def set_strings(lang: str, strings: Dict[str, str]) -> None:
    """Register a dictionary of strings for a language code."""
    _strings[lang] = dict(strings)


def available_languages() -> list[str]:
    """Return the list of registered language codes."""
    return list(_strings.keys())


def set_language(code: str) -> None:
    """Set the active language code."""
    global _current_language
    _current_language = code


def t(key: str, **kwargs) -> str:
    """Translate a key using the active language, with {placeholder} support."""
    strings = _strings.get(_current_language, {})
    result = strings.get(key, key)
    if kwargs:
        try:
            result = result.format(**kwargs)
        except (KeyError, IndexError):
            pass
    return result


__all__ = ["set_strings", "t", "available_languages", "set_language"]
