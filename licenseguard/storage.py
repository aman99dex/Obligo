"""
SQLite persistence for scan history — the audit trail every scan run appends
to. Uses the stdlib sqlite3 module only, so there's no new dependency for the
default (single-engineer, local) storage tier described in the research doc.
"""

import hashlib
import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path

from licenseguard.core.context import Context
from licenseguard.core.evaluator import Finding
from licenseguard.core.sbom import SBOM

_SCHEMA = """
CREATE TABLE IF NOT EXISTS contexts (
    hash TEXT PRIMARY KEY,
    content TEXT NOT NULL,
    first_seen TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_runs (
    id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    scanner TEXT NOT NULL,
    context_hash TEXT NOT NULL REFERENCES contexts(hash),
    scanned_at TEXT NOT NULL,
    total_packages INTEGER NOT NULL,
    critical_count INTEGER NOT NULL,
    warning_count INTEGER NOT NULL,
    info_count INTEGER NOT NULL,
    unknown_count INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    scan_run_id TEXT NOT NULL REFERENCES scan_runs(id),
    severity TEXT NOT NULL,
    license_id TEXT NOT NULL,
    message TEXT NOT NULL,
    affected_packages TEXT NOT NULL
);
"""


def default_db_path() -> Path:
    path = Path.home() / ".licenseguard" / "db.sqlite"
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def _connect(db_path: Path | None = None) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path or default_db_path())
    conn.executescript(_SCHEMA)
    return conn


def _context_hash(context: Context) -> str:
    payload = json.dumps(context.model_dump(), sort_keys=True)
    return hashlib.sha256(payload.encode()).hexdigest()[:16]


def record_scan(
    sbom: SBOM,
    context: Context,
    findings: list[Finding],
    db_path: Path | None = None,
) -> str:
    conn = _connect(db_path)
    try:
        context_hash = _context_hash(context)
        conn.execute(
            "INSERT OR IGNORE INTO contexts (hash, content, first_seen) VALUES (?, ?, ?)",
            (
                context_hash,
                json.dumps(context.model_dump()),
                datetime.now(timezone.utc).isoformat(),
            ),
        )

        run_id = str(uuid.uuid4())
        counts = {"critical": 0, "warning": 0, "info": 0, "unknown": 0}
        for f in findings:
            if f.severity in counts:
                counts[f.severity] += 1

        conn.execute(
            "INSERT INTO scan_runs "
            "(id, target, scanner, context_hash, scanned_at, total_packages, "
            " critical_count, warning_count, info_count, unknown_count) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                run_id,
                sbom.scan_target,
                sbom.scanner,
                context_hash,
                sbom.scanned_at.isoformat(),
                len(sbom.packages),
                counts["critical"],
                counts["warning"],
                counts["info"],
                counts["unknown"],
            ),
        )

        for finding in findings:
            conn.execute(
                "INSERT INTO findings "
                "(id, scan_run_id, severity, license_id, message, affected_packages) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    str(uuid.uuid4()),
                    run_id,
                    finding.severity,
                    finding.license_id,
                    finding.message,
                    json.dumps(finding.affected_packages),
                ),
            )

        conn.commit()
        return run_id
    finally:
        conn.close()


def list_scan_runs(db_path: Path | None = None, limit: int = 50) -> list[dict]:
    conn = _connect(db_path)
    try:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM scan_runs ORDER BY scanned_at DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()
