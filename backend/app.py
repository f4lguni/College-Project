from __future__ import annotations

import sqlite3
from datetime import datetime
from pathlib import Path
from threading import Lock
from typing import Any

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field


BASE_DIR = Path(__file__).resolve().parent
PROJECT_DIR = BASE_DIR.parent
DB_PATH = BASE_DIR / "ids_logs.db"
DASHBOARD_PATH = PROJECT_DIR / "dashboard" / "index.html"
active_db_path = DB_PATH

db_lock = Lock()
app = FastAPI(title="Hybrid Edge IoT IDS/IPS Honeypot API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


class IDSLog(BaseModel):
    device_id: str = "ESP32_IDS_01"
    client_ip: str = Field(alias="ip")
    trust_score: int = Field(alias="trust")
    risk: str
    severity: str = "LOW"
    event_type: str = Field(alias="attack")
    reason: str = "No reason supplied"
    action: str = "ALLOW"
    temperature: float = 0
    submitted_temperature: float | None = None
    motion: int = 0

    model_config = {"populate_by_name": True, "extra": "ignore"}


class HoneypotLog(BaseModel):
    device_id: str = "ESP32_HONEYPOT_01"
    attacker_ip: str = Field(alias="ip")
    method: str = "UNKNOWN"
    path: str = "/"
    payload: str = ""
    user_agent: str = ""

    model_config = {"populate_by_name": True, "extra": "ignore"}


def now_text() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def db_needs_recovery(error: sqlite3.OperationalError) -> bool:
    message = str(error).lower()
    return "disk i/o error" in message or "malformed" in message


def open_db() -> sqlite3.Connection:
    active_db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(active_db_path, timeout=5)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=MEMORY")
    conn.execute("PRAGMA synchronous=OFF")
    return conn


def backup_database_file(reason: str) -> Path | None:
    if not active_db_path.exists():
        return None

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_path = active_db_path.with_name(f"{active_db_path.stem}_backup_{timestamp}.db")
    active_db_path.replace(backup_path)
    print(f"Database backup created at {backup_path} ({reason})")
    return backup_path


def recover_database(reason: str) -> None:
    global active_db_path

    with db_lock:
        active_db_path = DB_PATH
        try:
            backup_database_file(reason)
        except PermissionError:
            active_db_path = DB_PATH.with_name(f"{DB_PATH.stem}_recovered.db")
            print(f"Primary database locked; switching to recovery database {active_db_path}")

        conn = open_db()
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ids_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id TEXT NOT NULL,
                    client_ip TEXT NOT NULL,
                    trust_score INTEGER NOT NULL,
                    risk TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    action TEXT NOT NULL,
                    temperature REAL NOT NULL,
                    submitted_temperature REAL,
                    motion INTEGER NOT NULL,
                    timestamp TEXT NOT NULL
                )
                """
            )
            ensure_ids_log_columns(conn)
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS honeypot_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id TEXT NOT NULL,
                    attacker_ip TEXT NOT NULL,
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    user_agent TEXT NOT NULL,
                    timestamp TEXT NOT NULL
                )
                """
            )
            conn.commit()
        finally:
            conn.close()


def run_db(operation):
    last_error = None

    for attempt in range(2):
        try:
            with db_lock:
                conn = open_db()
                try:
                    result = operation(conn)
                    conn.commit()
                    return result
                finally:
                    conn.close()
        except sqlite3.OperationalError as error:
            last_error = error
            if attempt == 0 and db_needs_recovery(error):
                recover_database(str(error))
                continue
            raise

    raise last_error  # pragma: no cover


def validate_database() -> None:
    try:
        with db_lock:
            conn = open_db()
            try:
                result = conn.execute("PRAGMA integrity_check").fetchone()
            finally:
                conn.close()

        if result and result[0] != "ok":
            recover_database("integrity check failed")
    except sqlite3.OperationalError as error:
        if db_needs_recovery(error):
            recover_database(str(error))
            return
        raise


def rows_to_dicts(rows: list[sqlite3.Row]) -> list[dict[str, Any]]:
    return [dict(row) for row in rows]


def clamp_limit(limit: int, default: int = 100, maximum: int = 500) -> int:
    if limit <= 0:
        return default
    return min(limit, maximum)


def ensure_ids_log_columns(conn: sqlite3.Connection) -> None:
    columns = {
        row["name"] for row in conn.execute("PRAGMA table_info(ids_logs)").fetchall()
    }
    if "submitted_temperature" not in columns:
        conn.execute("ALTER TABLE ids_logs ADD COLUMN submitted_temperature REAL")


def init_db() -> None:
    def operation(conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ids_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id TEXT NOT NULL,
                client_ip TEXT NOT NULL,
                trust_score INTEGER NOT NULL,
                risk TEXT NOT NULL,
                severity TEXT NOT NULL,
                event_type TEXT NOT NULL,
                reason TEXT NOT NULL,
                action TEXT NOT NULL,
                temperature REAL NOT NULL,
                submitted_temperature REAL,
                motion INTEGER NOT NULL,
                timestamp TEXT NOT NULL
            )
            """
        )
        ensure_ids_log_columns(conn)
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS honeypot_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id TEXT NOT NULL,
                attacker_ip TEXT NOT NULL,
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                payload TEXT NOT NULL,
                user_agent TEXT NOT NULL,
                timestamp TEXT NOT NULL
            )
            """
        )

    run_db(operation)


@app.on_event("startup")
def startup() -> None:
    validate_database()
    init_db()


@app.get("/", response_model=None)
def dashboard():
    if DASHBOARD_PATH.exists():
        return FileResponse(DASHBOARD_PATH)
    return {"message": "Dashboard file not found", "api_docs": "/docs"}


@app.get("/health")
def health() -> dict[str, str]:
    run_db(lambda conn: conn.execute("SELECT 1").fetchone())
    return {"status": "running", "database": "connected"}


@app.post("/log")
def receive_ids_log(log: IDSLog) -> dict[str, str]:
    def operation(conn: sqlite3.Connection) -> None:
        ensure_ids_log_columns(conn)
        conn.execute(
            """
            INSERT INTO ids_logs (
                device_id, client_ip, trust_score, risk, severity, event_type,
                reason, action, temperature, submitted_temperature, motion, timestamp
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                log.device_id,
                log.client_ip,
                log.trust_score,
                log.risk,
                log.severity,
                log.event_type,
                log.reason,
                log.action,
                log.temperature,
                log.submitted_temperature,
                log.motion,
                now_text(),
            ),
        )

    run_db(operation)
    return {"status": "stored", "type": "ids"}


@app.post("/honeypot")
def receive_honeypot_log(log: HoneypotLog) -> dict[str, str]:
    def operation(conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            INSERT INTO honeypot_logs (
                device_id, attacker_ip, method, path, payload, user_agent, timestamp
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                log.device_id,
                log.attacker_ip,
                log.method,
                log.path,
                log.payload[:2000],
                log.user_agent[:300],
                now_text(),
            ),
        )

    run_db(operation)
    return {"status": "stored", "type": "honeypot"}


@app.get("/logs")
def get_logs(limit: int = 100) -> list[dict[str, Any]]:
    safe_limit = clamp_limit(limit)
    rows = run_db(
        lambda conn: conn.execute(
            "SELECT * FROM ids_logs ORDER BY id DESC LIMIT ?",
            (safe_limit,),
        ).fetchall()
    )
    return rows_to_dicts(rows)


@app.get("/alerts")
def get_alerts(limit: int = 100) -> list[dict[str, Any]]:
    safe_limit = clamp_limit(limit)
    rows = run_db(
        lambda conn: conn.execute(
            """
            SELECT * FROM ids_logs
            WHERE event_type != 'NORMAL'
            ORDER BY id DESC
            LIMIT ?
            """,
            (safe_limit,),
        ).fetchall()
    )
    return rows_to_dicts(rows)


@app.get("/trust-scores")
def get_trust_scores(limit: int = 100) -> list[dict[str, Any]]:
    safe_limit = clamp_limit(limit)
    rows = run_db(
        lambda conn: conn.execute(
            """
            SELECT client_ip, trust_score, risk, severity, timestamp
            FROM ids_logs
            ORDER BY id DESC
            LIMIT ?
            """,
            (safe_limit,),
        ).fetchall()
    )
    return rows_to_dicts(rows)


@app.get("/honeypot-logs")
def get_honeypot_logs(limit: int = 100) -> list[dict[str, Any]]:
    safe_limit = clamp_limit(limit)
    rows = run_db(
        lambda conn: conn.execute(
            "SELECT * FROM honeypot_logs ORDER BY id DESC LIMIT ?",
            (safe_limit,),
        ).fetchall()
    )
    return rows_to_dicts(rows)


@app.get("/timeline")
def get_timeline(limit: int = 50) -> list[dict[str, Any]]:
    safe_limit = clamp_limit(limit, default=50)
    rows = run_db(
        lambda conn: conn.execute(
            """
            SELECT
                timestamp,
                trust_score,
                temperature,
                submitted_temperature,
                COALESCE(submitted_temperature, temperature) AS timeline_temperature,
                event_type,
                severity
            FROM ids_logs
            ORDER BY id DESC
            LIMIT ?
            """,
            (safe_limit,),
        ).fetchall()
    )
    return rows_to_dicts(rows)


@app.get("/summary")
def get_summary() -> dict[str, Any]:
    def operation(conn: sqlite3.Connection) -> dict[str, Any]:
        total_alerts = conn.execute(
            "SELECT COUNT(*) AS count FROM ids_logs WHERE event_type != 'NORMAL'"
        ).fetchone()["count"]
        honeypot_hits = conn.execute(
            "SELECT COUNT(*) AS count FROM honeypot_logs"
        ).fetchone()["count"]
        avg_trust = conn.execute(
            "SELECT AVG(trust_score) AS value FROM ids_logs"
        ).fetchone()["value"]
        critical_clients = conn.execute(
            """
            SELECT COUNT(DISTINCT client_ip) AS count
            FROM ids_logs
            WHERE risk = 'CRITICAL'
            """
        ).fetchone()["count"]
        return {
            "total_alerts": total_alerts,
            "honeypot_hits": honeypot_hits,
            "average_trust": round(avg_trust or 100, 2),
            "critical_clients": critical_clients,
        }

    return run_db(operation)
