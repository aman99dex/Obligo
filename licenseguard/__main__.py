"""Enables `python -m licenseguard` as an alternative to the console script —
useful when the scripts directory isn't on PATH (containers, CI runners)."""

from licenseguard.cli import app

app()
