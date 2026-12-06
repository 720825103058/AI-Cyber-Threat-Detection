
import os
import sqlite3
import csv
import io
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, Response
)
from werkzeug.security import generate_password_hash, check_password_hash


# ----------------------------------
# APP SETTINGS AND IST TIME
# ----------------------------------

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "local-development-key")

IST = ZoneInfo("Asia/Kolkata")


def get_ist_time():
    return datetime.now(IST).strftime("%Y-%m-%d %H:%M:%S")


def get_ist_cutoff(minutes):
    return (
        datetime.now(IST) - timedelta(minutes=minutes)
    ).strftime("%Y-%m-%d %H:%M:%S")


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE_PATH = os.path.join(BASE_DIR, "database", "cyber_security.db")


# ----------------------------------
# DATABASE CONNECTION
# ----------------------------------

def get_db_connection():
    os.makedirs(os.path.dirname(DATABASE_PATH), exist_ok=True)

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    return connection


# ----------------------------------
# CREATE DATABASE TABLES
# ----------------------------------

def setup_database():
    connection = get_db_connection()

    try:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT,
                username TEXT UNIQUE,
                email TEXT,
                phone TEXT,
                password_hash TEXT,
                created_at TIMESTAMP
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS login_activity (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                username TEXT,
                ip_address TEXT,
                login_status TEXT,
                login_time TIMESTAMP
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS security_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT,
                alert_type TEXT,
                risk_level TEXT,
                description TEXT,
                alert_time TIMESTAMP
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS request_activity (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT,
                request_path TEXT,
                request_time TIMESTAMP
            )
        """)

        # One-time conversion of old SQLite UTC timestamps to IST.
        # This marker prevents timestamps from being converted twice.
        connection.execute("""
            CREATE TABLE IF NOT EXISTS timezone_migration (
                migration_name TEXT PRIMARY KEY
            )
        """)

        migrated = connection.execute("""
            SELECT migration_name
            FROM timezone_migration
            WHERE migration_name = 'utc_to_ist_v1'
        """).fetchone()

        if migrated is None:
            for table, column in [
                ("users", "created_at"),
                ("login_activity", "login_time"),
                ("security_alerts", "alert_time"),
                ("request_activity", "request_time")
            ]:
                connection.execute(
                    f"""
                    UPDATE {table}
                    SET {column} = datetime({column}, '+5 hours', '+30 minutes')
                    WHERE {column} IS NOT NULL
                    """
                )

            connection.execute("""
                INSERT INTO timezone_migration (migration_name)
                VALUES ('utc_to_ist_v1')
            """)

        connection.commit()

    finally:
        connection.close()


# ----------------------------------
# SECURITY ALERT CREATION
# ----------------------------------

def create_alert(username, alert_type, description, ip_address=None):
    connection = get_db_connection()

    try:
        cutoff = get_ist_cutoff(10)

        existing_alert = connection.execute("""
            SELECT id FROM security_alerts
            WHERE username = ?
            AND alert_type = ?
            AND alert_time >= ?
            LIMIT 1
        """, (username, alert_type, cutoff)).fetchone()

        if existing_alert is None:
            connection.execute("""
                INSERT INTO security_alerts
                (username, alert_type, risk_level, description, alert_time)
                VALUES (?, ?, ?, ?, ?)
            """, (
                username,
                alert_type,
                "High",
                description,
                get_ist_time()
            ))

            connection.commit()

    finally:
        connection.close()


# ----------------------------------
# AI ANOMALY DETECTION
# ----------------------------------

try:
    from ml_model.database_analyzer import analyze_user_activity
except Exception:
    analyze_user_activity = None


# ----------------------------------
# REQUEST MONITORING
# ----------------------------------

@app.before_request
def monitor_requests():

    if request.endpoint == "static":
        return

    ip_address = request.remote_addr or "Unknown"
    connection = get_db_connection()

    try:
        connection.execute("""
            INSERT INTO request_activity
            (ip_address, request_path, request_time)
            VALUES (?, ?, ?)
        """, (
            ip_address,
            request.path,
            get_ist_time()
        ))

        connection.commit()

        cutoff = get_ist_cutoff(1)

        request_count = connection.execute("""
            SELECT COUNT(*) FROM request_activity
            WHERE ip_address = ?
            AND request_time >= ?
        """, (ip_address, cutoff)).fetchone()[0]

    finally:
        connection.close()

    if request_count > 60:
        create_alert(
            "Unknown",
            "Excessive Requests",
            "More than 60 requests detected from IP: " + ip_address,
            ip_address
        )


# ----------------------------------
# HOME / LOGIN PAGE
# ----------------------------------

@app.route("/")
def home():
    return render_template("login.html")


# ----------------------------------
# USER REGISTRATION
# ----------------------------------

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        full_name = request.form.get("full_name", "").strip()
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        phone = request.form.get("phone", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not username or not password:
            flash("Username and password are required.")
            return redirect(url_for("register"))

        if password != confirm_password:
            flash("Passwords do not match.")
            return redirect(url_for("register"))

        password_hash = generate_password_hash(password)
        connection = get_db_connection()

        try:
            connection.execute("""
                INSERT INTO users
                (full_name, username, email, phone, password_hash, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                full_name,
                username,
                email,
                phone,
                password_hash,
                get_ist_time()
            ))

            connection.commit()
            flash("Registration successful. Please login.")
            return redirect(url_for("home"))

        except sqlite3.IntegrityError:
            flash("Username already exists. Choose another username.")
            return redirect(url_for("register"))

        finally:
            connection.close()

    return render_template("register.html")


# ----------------------------------
# USER LOGIN
# ----------------------------------

@app.route("/login", methods=["POST"])
def login():

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    ip_address = request.remote_addr or "Unknown"

    connection = get_db_connection()

    try:
        user = connection.execute("""
            SELECT * FROM users
            WHERE username = ?
        """, (username,)).fetchone()

        if user and check_password_hash(user["password_hash"], password):

            connection.execute("""
                INSERT INTO login_activity
                (user_id, username, ip_address, login_status, login_time)
                VALUES (?, ?, ?, ?, ?)
            """, (
                user["id"],
                username,
                ip_address,
                "Success",
                get_ist_time()
            ))

            connection.commit()

            session["user_id"] = user["id"]
            session["username"] = username

            connection.close()

            if analyze_user_activity:
                try:
                    analyze_user_activity(username)
                except Exception as error:
                    print("AI analysis error:", error)

            return redirect(url_for("dashboard"))

        else:

            connection.execute("""
                INSERT INTO login_activity
                (user_id, username, ip_address, login_status, login_time)
                VALUES (?, ?, ?, ?, ?)
            """, (
                user["id"] if user else None,
                username,
                ip_address,
                "Failed",
                get_ist_time()
            ))

            connection.commit()

            cutoff = get_ist_cutoff(10)

            failed_user_attempts = connection.execute("""
                SELECT COUNT(*) FROM login_activity
                WHERE username = ?
                AND login_status = 'Failed'
                AND login_time >= ?
            """, (username, cutoff)).fetchone()[0]

            failed_ip_attempts = connection.execute("""
                SELECT COUNT(*) FROM login_activity
                WHERE ip_address = ?
                AND login_status = 'Failed'
                AND login_time >= ?
            """, (ip_address, cutoff)).fetchone()[0]

            connection.close()

            if failed_user_attempts >= 5:
                create_alert(
                    username,
                    "Repeated Failed Login",
                    "Multiple failed login attempts detected for " + username,
                    ip_address
                )

            if failed_ip_attempts >= 10:
                create_alert(
                    username,
                    "Brute Force Attack",
                    "Repeated failed login attempts detected from IP: " + ip_address,
                    ip_address
                )

            flash("Invalid username or password.")
            return redirect(url_for("home"))

    except Exception:
        connection.close()
        raise


# ----------------------------------
# DASHBOARD
# ----------------------------------

@app.route("/dashboard")
def dashboard():

    if "user_id" not in session:

        ip_address = request.remote_addr or "Unknown"

        create_alert(
            "Unknown",
            "Unauthorized Access",
            "Someone attempted to access the dashboard without logging in.",
            ip_address
        )

        flash("Please login to view the dashboard.")
        return redirect(url_for("home"))

    connection = get_db_connection()

    try:
        total_users = connection.execute("""
            SELECT COUNT(*) FROM users
        """).fetchone()[0]

        total_logins = connection.execute("""
            SELECT COUNT(*) FROM login_activity
        """).fetchone()[0]

        successful_logins = connection.execute("""
            SELECT COUNT(*) FROM login_activity
            WHERE login_status = 'Success'
        """).fetchone()[0]

        failed_logins = connection.execute("""
            SELECT COUNT(*) FROM login_activity
            WHERE login_status = 'Failed'
        """).fetchone()[0]

        high_risk_alerts = connection.execute("""
            SELECT COUNT(*) FROM security_alerts
            WHERE risk_level = 'High'
        """).fetchone()[0]

        recent_activity = connection.execute("""
            SELECT username, ip_address, login_status, login_time
            FROM login_activity
            ORDER BY id DESC
            LIMIT 10
        """).fetchall()

        alerts = connection.execute("""
            SELECT username, alert_type, risk_level,
                   description, alert_time
            FROM security_alerts
            ORDER BY id DESC
            LIMIT 10
        """).fetchall()

    finally:
        connection.close()

    return render_template(
        "dashboard.html",
        total_users=total_users,
        total_logins=total_logins,
        successful_logins=successful_logins,
        failed_logins=failed_logins,
        high_risk_alerts=high_risk_alerts,
        recent_activity=recent_activity,
        alerts=alerts
    )


# ----------------------------------
# DAILY SECURITY REPORT
# ----------------------------------

@app.route("/daily-report")
def daily_report():

    if "user_id" not in session:
        flash("Please login to view the report.")
        return redirect(url_for("home"))

    connection = get_db_connection()

    try:
        today = datetime.now(IST).strftime("%Y-%m-%d")

        today_logins = connection.execute("""
            SELECT COUNT(*)
            FROM login_activity
            WHERE date(login_time) = ?
        """, (today,)).fetchone()[0]

        today_success = connection.execute("""
            SELECT COUNT(*)
            FROM login_activity
            WHERE login_status = 'Success'
            AND date(login_time) = ?
        """, (today,)).fetchone()[0]

        today_failed = connection.execute("""
            SELECT COUNT(*)
            FROM login_activity
            WHERE login_status = 'Failed'
            AND date(login_time) = ?
        """, (today,)).fetchone()[0]

        today_alerts = connection.execute("""
            SELECT COUNT(*)
            FROM security_alerts
            WHERE risk_level = 'High'
            AND date(alert_time) = ?
        """, (today,)).fetchone()[0]

    finally:
        connection.close()

    return render_template(
        "daily_report.html",
        today_logins=today_logins,
        today_success=today_success,
        today_failed=today_failed,
        today_alerts=today_alerts
    )


# ----------------------------------
# DOWNLOAD SECURITY REPORT
# ----------------------------------

@app.route("/download-report")
def download_report():

    if "user_id" not in session:
        flash("Please login to download the report.")
        return redirect(url_for("home"))

    connection = get_db_connection()

    try:
        report_data = connection.execute("""
            SELECT username, alert_type, risk_level,
                   description, alert_time
            FROM security_alerts
            ORDER BY id DESC
        """).fetchall()

    finally:
        connection.close()

    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow([
        "Username",
        "Alert Type",
        "Risk Level",
        "Description",
        "Alert Time (IST)"
    ])

    for alert in report_data:
        writer.writerow([
            alert["username"],
            alert["alert_type"],
            alert["risk_level"],
            alert["description"],
            alert["alert_time"]
        ])

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={
            "Content-Disposition":
            "attachment; filename=security_report.csv"
        }
    )


# ----------------------------------
# LOGOUT
# ----------------------------------

@app.route("/logout")
def logout():

    session.clear()
    flash("You have been logged out.")

    return redirect(url_for("home"))


# ----------------------------------
# START APPLICATION
# ----------------------------------

setup_database()

if __name__ == "__main__":
    app.run(debug=True)
