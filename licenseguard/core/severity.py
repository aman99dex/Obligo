"""
Single source of truth for finding-severity ordering and display styling.

Previously defined independently in three places (evaluator.py, reporter/
terminal.py, cli.py's db_show) with no shared source — they could silently
drift out of sync. Consolidated here.

Ordering is deliberately NOT alphabetical or "as the Finding model declares
severities": "unknown" (normalize() couldn't even parse the license string)
ranks above "info" (a recognized license just not yet in the rules DB) —
not knowing what a license is at all is a bigger blind spot than knowing
it's merely uncatalogued.
"""

SEVERITY_ORDER = {"critical": 0, "warning": 1, "unknown": 2, "info": 3, "safe": 4}

SEVERITY_STYLE = {
    "critical": "bold red",
    "warning": "bold yellow",
    "unknown": "dim white",
    "info": "cyan",
    "safe": "green",
}

SEVERITY_LABEL = {
    "critical": "CRITICAL",
    "warning": "WARNING",
    "unknown": "UNKNOWN",
    "info": "INFO",
    "safe": "SAFE",
}
