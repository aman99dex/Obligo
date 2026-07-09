"""Enables `python -m obligo` as an alternative to the console script —
useful when the scripts directory isn't on PATH (containers, CI runners)."""

from obligo.cli import app

app()
