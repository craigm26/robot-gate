"""Shared default ports, models, and documentation URLs for `robot-gate`."""

from __future__ import annotations

DEFAULT_CONSOLE_PORT: int = 8785
DEFAULT_WATCHDOG_PORT: int = 8786
DEFAULT_OLLAMA_PORT: int = 11434
DEFAULT_OLLAMA_MODEL: str = "qwen3.5:4b"
DOCS_DENY_CODE_BASE_URL: str = "https://graftrobotics.ai/docs/#code-"

__all__ = [
    "DEFAULT_CONSOLE_PORT",
    "DEFAULT_OLLAMA_MODEL",
    "DEFAULT_OLLAMA_PORT",
    "DEFAULT_WATCHDOG_PORT",
    "DOCS_DENY_CODE_BASE_URL",
]
