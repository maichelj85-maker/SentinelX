import sqlite3
from datetime import datetime
from core.config import DATABASE_PATH


def get_connection():
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_type TEXT NOT NULL,
            target TEXT NOT NULL,
            risk_level TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            status TEXT NOT NULL,
            details TEXT,
            created_at TEXT NOT NULL
        )
    """)

    connection.commit()
    connection.close()


def save_scan(scan_type, target, risk_level, risk_score, status, details=""):
    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO scans (
            scan_type,
            target,
            risk_level,
            risk_score,
            status,
            details,
            created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        scan_type,
        target,
        risk_level,
        risk_score,
        status,
        details,
        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ))

    connection.commit()
    scan_id = cursor.lastrowid
    connection.close()

    return scan_id


def get_recent_scans(limit=10):
    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute("""
        SELECT * FROM scans
        ORDER BY id DESC
        LIMIT ?
    """, (limit,))

    results = cursor.fetchall()
    connection.close()

    return results


def get_scan_statistics():
    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute("SELECT COUNT(*) FROM scans")
    total = cursor.fetchone()[0]

    cursor.execute("""
        SELECT COUNT(*) FROM scans
        WHERE risk_level = 'High'
    """)
    high_risk = cursor.fetchone()[0]

    cursor.execute("""
        SELECT COUNT(*) FROM scans
        WHERE risk_level = 'Medium'
    """)
    medium_risk = cursor.fetchone()[0]

    cursor.execute("""
        SELECT COUNT(*) FROM scans
        WHERE risk_level = 'Low'
    """)
    low_risk = cursor.fetchone()[0]

    connection.close()

    return {
        "total": total,
        "high": high_risk,
        "medium": medium_risk,
        "low": low_risk
    }