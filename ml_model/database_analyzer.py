from pathlib import Path
from datetime import datetime
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from database.db import get_db_connection
from ml_model.anomaly_detection import detect_activity


def analyze_user_activity(username):

    connection = get_db_connection()

    try:

        # Count failed login attempts in last 10 minutes
        failed_attempts = connection.execute(
            """
            SELECT COUNT(*)
            FROM login_activity
            WHERE username = ?
            AND login_status = 'Failed'
            AND login_time >= datetime('now', '-10 minutes')
            """,
            (username,)
        ).fetchone()[0]

        # Count recent login attempts
        recent_attempts = connection.execute(
            """
            SELECT COUNT(*)
            FROM login_activity
            WHERE username = ?
            AND login_time >= datetime('now', '-1 minute')
            """,
            (username,)
        ).fetchone()[0]

        # Get latest login time
        latest_login = connection.execute(
            """
            SELECT login_time
            FROM login_activity
            WHERE username = ?
            ORDER BY id DESC
            LIMIT 1
            """,
            (username,)
        ).fetchone()

        if latest_login:
            try:
                login_hour = datetime.fromisoformat(
                    latest_login["login_time"]
                ).hour
            except (ValueError, TypeError):
                login_hour = datetime.now().hour
        else:
            login_hour = datetime.now().hour

        # AI anomaly detection
        result = detect_activity(
            failed_attempts=failed_attempts,
            login_hour=login_hour,
            requests_per_minute=recent_attempts
        )

        print("Username:", username)
        print("Failed attempts:", failed_attempts)
        print("Recent login attempts:", recent_attempts)
        print("AI Detection:", result)

        # Prevent duplicate alerts
        if result == "Unusual Activity":

            existing_alert = connection.execute(
                """
                SELECT id
                FROM security_alerts
                WHERE username = ?
                AND alert_type = ?
                AND alert_time >= datetime('now', '-10 minutes')
                LIMIT 1
                """,
                (username, "AI Anomaly Detection")
            ).fetchone()

            if existing_alert is None:

                connection.execute(
                    """
                    INSERT INTO security_alerts
                    (username, alert_type, risk_level, description)
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        username,
                        "AI Anomaly Detection",
                        "High",
                        "AI model detected unusual login activity"
                    )
                )

                connection.commit()
                print("AI Security Alert Created!")

            else:
                print("Recent AI Alert Already Exists!")

        return result

    finally:
        connection.close()


if __name__ == "__main__":

    username = input(
        "Enter your registered username: "
    ).strip()

    if username:
        analyze_user_activity(username)
    else:
        print("Username cannot be empty.")