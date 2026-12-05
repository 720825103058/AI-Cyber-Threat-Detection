# AI-Based Cyber Threat Detection & Monitoring System

## 1. Project Overview

An AI-powered cybersecurity monitoring system designed to detect suspicious activities, monitor unusual login behavior, and generate security alerts.

## 2. Abstract

This project is a web-based cybersecurity application that monitors user login activities and identifies suspicious behavior. It uses Python, Flask, SQLite, and Machine Learning techniques to detect unusual activities, repeated failed login attempts, brute-force attacks, and unauthorized access.

The system provides a security dashboard, sound notifications, daily security reports, and CSV report downloads.

## 3. Problem Statement

Traditional login systems may not effectively identify suspicious activities such as repeated failed login attempts, brute-force attacks, and unusual access patterns. A monitoring system is needed to detect potential threats and generate timely security alerts.

## 4. Objectives

- Develop secure user registration and login.
- Monitor successful and failed login attempts.
- Detect brute-force attacks and repeated failures.
- Identify unusual activities using Machine Learning.
- Generate security alerts.
- Provide a security monitoring dashboard.
- Generate daily reports and CSV downloads.

## 5. Key Features

- User Registration and Login
- Secure Password Hashing
- Failed Login Monitoring
- Brute Force Attack Detection
- Excessive Request Detection
- Unauthorized Access Detection
- IP Address Logging
- Machine Learning-Based Anomaly Detection
- Security Dashboard with Charts
- Automatic Sound Alerts
- Daily Security Reports
- CSV Report Download

## 6. Technologies Used

- Frontend: HTML, CSS, JavaScript
- Backend: Python, Flask
- Database: SQLite
- Machine Learning: Scikit-learn, Isolation Forest
- Data Processing: NumPy
- Version Control: Git and GitHub

## 7. System Architecture

1. User Interface
2. Authentication Module
3. Activity Monitoring Module
4. Threat Detection Module
5. Machine Learning Module
6. Security Alert Module
7. SQLite Database
8. Report Generation Module

## 8. Project Structure

- `app.py` – Main application
- `ml_model/` – Machine learning modules
- `templates/` – HTML templates
- `static/` – CSS and frontend files
- `requirements.txt` – Project dependencies

## 9. How to Run

1. Clone the repository.
2. Open the project folder in VS Code.
3. Install dependencies:

```bash
pip install -r requirements.txt
```

4. Run the application:

```bash
python app.py
```

5. Open the browser and visit:

`http://127.0.0.1:5000/`

6. Register and log in to access the dashboard.

## 10. Future Enhancements

- Email notifications for critical alerts
- Advanced Machine Learning models
- Multi-factor authentication
- IP reputation checking
- Cloud-based deployment
- Advanced security analytics

## 11. Conclusion

This project demonstrates how Artificial Intelligence and web technologies can be combined to monitor login activities and detect potential cybersecurity threats. The dashboard, alerts, and reports provide a simple way to monitor suspicious activities.

## 12. Project Type

Academic Mini Project – Cybersecurity and Artificial Intelligence
