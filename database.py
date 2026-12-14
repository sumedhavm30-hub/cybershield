
import sqlite3

DATABASE = "/tmp/cybershield.db"


def create_table():
    connection = sqlite3.connect(DATABASE)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS url_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            hostname TEXT,
            score INTEGER,
            severity TEXT,
            analysed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS app_settings (
            setting TEXT PRIMARY KEY,
            value TEXT
        )
    """)

    connection.commit()
    connection.close()


def save_url_analysis(url, hostname, score, severity):
    connection = sqlite3.connect(DATABASE)

    connection.execute("""
        INSERT INTO url_history (url, hostname, score, severity)
        VALUES (?, ?, ?, ?)
    """, (url, hostname, score, severity))

    connection.commit()
    connection.close()


def get_url_history():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row

    history = connection.execute("""
        SELECT * FROM url_history
        ORDER BY analysed_at DESC
    """).fetchall()

    connection.close()
    return history


def save_latest_network_file(file_path):
    connection = sqlite3.connect(DATABASE)

    connection.execute("""
        INSERT OR REPLACE INTO app_settings (setting, value)
        VALUES (?, ?)
    """, ("latest_network_file", file_path))

    connection.commit()
    connection.close()


def get_latest_network_file():
    connection = sqlite3.connect(DATABASE)

    result = connection.execute("""
        SELECT value FROM app_settings
        WHERE setting = ?
    """, ("latest_network_file",)).fetchone()

    connection.close()

    if result:
        return result[0]

    return "sample_network_logs.csv"
