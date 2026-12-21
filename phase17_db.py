import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).with_name("phishlab_phase17.db")
def create_database():

    connection = sqlite3.connect(DB_PATH)

    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_date TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            risk_level TEXT NOT NULL,
            keyword_count INTEGER NOT NULL,
            link_count INTEGER NOT NULL,
            suspicious_file_count INTEGER NOT NULL,
            sender_score INTEGER NOT NULL,
            url_score INTEGER NOT NULL,
            auth_score INTEGER NOT NULL, ml_result TEXT NOT NULL, decision TEXT NOT NULL, method TEXT NOT NULL
        )
    """)

    connection.commit()

    connection.close()

def save_scan(
    scan_date,
    risk_score,
    risk_level,
    keyword_count,
    link_count,
    suspicious_file_count,
    sender_score,
    url_score,
    auth_score, ml_result, decision, method
):

    connection = sqlite3.connect(DB_PATH)

    try:
        cursor = connection.cursor()

        cursor.execute("""
            INSERT INTO scans (
                scan_date,
                risk_score,
                risk_level,
                keyword_count,
                link_count,
                suspicious_file_count,
                sender_score,
                url_score,
                auth_score, ml_result, decision, method
            )

            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            scan_date,
            risk_score,
            risk_level,
            keyword_count,
            link_count,
            suspicious_file_count,
            sender_score,
            url_score,
            auth_score, ml_result, decision, method
        ))

        connection.commit()

    finally:
        connection.close()
def get_scans():

    connection = sqlite3.connect(DB_PATH)

    try:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT * FROM scans
            ORDER BY id DESC
        """)

        scans = cursor.fetchall()

        return scans

    finally:
        connection.close()
def delete_scan(scan_id):
    connection = sqlite3.connect(DB_PATH)

    try:
        cursor = connection.cursor()

        cursor.execute(
            "DELETE FROM scans WHERE id = ?",
            (scan_id,)
        )

        deleted = cursor.rowcount

        connection.commit()

        return deleted > 0

    finally:
        connection.close()
def delete_multiple_scans(scan_ids):
    if not scan_ids:
        return 0

    connection = sqlite3.connect(DB_PATH)

    try:
        cursor = connection.cursor()

        placeholders = ",".join("?" for _ in scan_ids)

        cursor.execute(
            f"DELETE FROM scans WHERE id IN ({placeholders})",
            tuple(scan_ids)
        )

        deleted = cursor.rowcount

        connection.commit()

        return deleted

    finally:
        connection.close()
def clear_scan_history():
    connection = sqlite3.connect(DB_PATH)

    try:
        cursor = connection.cursor()

        cursor.execute("DELETE FROM scans")

        deleted = cursor.rowcount

        connection.commit()

        return deleted

    finally:
        connection.close()
if __name__ == "__main__":

    create_database()

    scans = get_scans()

    print("PhishLab Scan History")
    print("----------------------")

    for scan in scans:
        print(scan)

    print("Total Scans:", len(scans))