import sqlite3
from pathlib import Path

DB_PATH = Path("data/eform.db")


def get_connection(db_path: Path = DB_PATH) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Path = DB_PATH) -> None:
    with get_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS submissions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                version TEXT NOT NULL,
                alg TEXT NOT NULL,
                form_id TEXT NOT NULL,
                submission_id TEXT UNIQUE NOT NULL,
                timestamp TEXT NOT NULL,
                kem_ct BLOB NOT NULL,
                nonce BLOB NOT NULL,
                ciphertext BLOB NOT NULL,
                signature BLOB
            )
            """
        )
        conn.commit()


def insert_submission(record: dict, db_path: Path = DB_PATH) -> None:
    init_db(db_path)
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO submissions (
                version, alg, form_id, submission_id, timestamp,
                kem_ct, nonce, ciphertext, signature
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record["version"],
                record["alg"],
                record["form_id"],
                record["submission_id"],
                record["timestamp"],
                record["kem_ct"],
                record["nonce"],
                record["ciphertext"],
                record.get("signature", b""),
            ),
        )
        conn.commit()


def fetch_all_submissions(db_path: Path = DB_PATH) -> list[dict]:
    init_db(db_path)
    with get_connection(db_path) as conn:
        rows = conn.execute("SELECT * FROM submissions ORDER BY id DESC").fetchall()
        return [dict(row) for row in rows]