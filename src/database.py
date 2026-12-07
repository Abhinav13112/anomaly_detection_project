import sqlite3
import os
import hashlib
from datetime import datetime

DATABASE_DIR = "database"
DATABASE_PATH = os.path.join(DATABASE_DIR, "logsentrix.db")

def get_connection():
    os.makedirs(DATABASE_DIR, exist_ok=True)
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def hash_password(password):
    # Standard SHA-256 password hashing
    salt = "logsentrix_salt_2026"
    return hashlib.sha256((password + salt).encode('utf-8')).hexdigest()

def init_db():
    conn = get_connection()
    cursor = conn.cursor()
    
    # 1. Create Users Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """)
    
    # 2. Create Analyses History Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS analyses_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        filename TEXT NOT NULL,
        upload_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        total_logs INTEGER NOT NULL,
        anomalies_count INTEGER NOT NULL,
        accuracy REAL NOT NULL,
        risk_score REAL NOT NULL,
        status TEXT NOT NULL DEFAULT 'Completed'
    )
    """)
    
    # 3. Create Detected Threats Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS detected_threats (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        analysis_id INTEGER,
        timestamp TEXT NOT NULL,
        ip_address TEXT NOT NULL,
        status_code INTEGER,
        message TEXT,
        threat_type TEXT NOT NULL,
        severity TEXT NOT NULL,
        confidence REAL NOT NULL,
        remediation TEXT,
        status TEXT NOT NULL DEFAULT 'Open',
        FOREIGN KEY(analysis_id) REFERENCES analyses_history(id) ON DELETE SET NULL
    )
    """)
    
    # Migration: Add xai_explanations and anomaly_score columns if missing
    for alter_sql in [
        "ALTER TABLE detected_threats ADD COLUMN xai_explanations TEXT",
        "ALTER TABLE detected_threats ADD COLUMN anomaly_score REAL DEFAULT 0.0",
        "ALTER TABLE analyses_history ADD COLUMN processing_ms REAL DEFAULT 0.0",
        "ALTER TABLE analyses_history ADD COLUMN source_format TEXT DEFAULT 'CSV'",
        "ALTER TABLE analyses_history ADD COLUMN skipped_rows INTEGER DEFAULT 0",
    ]:
        try:
            cursor.execute(alter_sql)
        except sqlite3.OperationalError:
            pass  # column already exists
    
    # 4. Create Audit Logs Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        username TEXT NOT NULL,
        action TEXT NOT NULL,
        details TEXT
    )
    """)
    
    # 5. Create Settings Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS settings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        key TEXT UNIQUE NOT NULL,
        value TEXT NOT NULL
    )
    """)
    
    conn.commit()
    
    # Seed default roles if not present
    cursor.execute("SELECT COUNT(*) FROM users")
    if cursor.fetchone()[0] == 0:
        default_users = [
            ("admin", hash_password("admin123"), "Admin"),
            ("analyst", hash_password("analyst123"), "Security Analyst"),
            ("viewer", hash_password("viewer123"), "Viewer")
        ]
        cursor.executemany("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)", default_users)
        conn.commit()
        
        # Log database creation
        cursor.execute("INSERT INTO audit_logs (username, action, details) VALUES (?, ?, ?)", 
                       ("system", "DB_INIT", "Database initialized and default user roles seeded."))
        conn.commit()
        
    # Seed default settings if not present
    default_settings = [
        ("detection_threshold", "0.08"),
        ("auto_refresh_interval", "5"),
        ("email_alerts_enabled", "False"),
        ("email_alerts_recipient", "security@company.com"),
        ("sound_alerts_enabled", "True"),
        ("active_model", "Isolation Forest")
    ]
    for key, val in default_settings:
        cursor.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", (key, val))
    
    conn.commit()
    conn.close()

# User Management Functions
def verify_user(username, password):
    conn = get_connection()
    cursor = conn.cursor()
    pwd_hash = hash_password(password)
    cursor.execute("SELECT username, role FROM users WHERE username = ? AND password_hash = ?", (username, pwd_hash))
    user = cursor.fetchone()
    conn.close()
    if user:
        return {"username": user["username"], "role": user["role"]}
    return None

def create_user(username, password, role, creator="admin"):
    conn = get_connection()
    cursor = conn.cursor()
    pwd_hash = hash_password(password)
    try:
        cursor.execute("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)", (username, pwd_hash, role))
        conn.commit()
        log_action(creator, "CREATE_USER", f"User '{username}' with role '{role}' successfully created.")
        conn.close()
        return True
    except sqlite3.IntegrityError:
        conn.close()
        return False

# Audit Logging
def log_action(username, action, details=None):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("INSERT INTO audit_logs (username, action, details) VALUES (?, ?, ?)", (username, action, details))
    conn.commit()
    conn.close()

def get_audit_logs(limit=200):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT timestamp, username, action, details FROM audit_logs ORDER BY timestamp DESC LIMIT ?", (limit,))
    rows = cursor.fetchall()
    conn.close()
    return rows

# Analysis Run Tracking
def add_analysis_run(
    filename,
    total_logs,
    anomalies_count,
    accuracy,
    risk_score,
    processing_ms=0.0,
    source_format="Structured CSV",
    skipped_rows=0,
):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO analyses_history (
            filename, total_logs, anomalies_count, accuracy, risk_score,
            processing_ms, source_format, skipped_rows
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        filename,
        total_logs,
        anomalies_count,
        round(float(accuracy), 2),
        round(float(risk_score), 2),
        round(float(processing_ms), 2),
        source_format,
        int(skipped_rows),
    ))
    run_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return run_id

def get_analyses_history(limit=50):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM analyses_history ORDER BY id DESC LIMIT ?", (limit,))
    rows = cursor.fetchall()
    conn.close()
    return rows

def get_analysis_by_id(analysis_id):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM analyses_history WHERE id = ?", (analysis_id,))
    row = cursor.fetchone()
    conn.close()
    return row

# Threat Management
def add_threat(
    analysis_id,
    timestamp,
    ip_address,
    status_code,
    message,
    threat_type,
    severity,
    confidence,
    remediation,
    xai_explanations=None,
    anomaly_score=0.0,
):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO detected_threats (
            analysis_id, timestamp, ip_address, status_code, message,
            threat_type, severity, confidence, remediation, xai_explanations,
            anomaly_score, status
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Open')
    """, (
        analysis_id,
        timestamp,
        ip_address,
        status_code,
        message,
        threat_type,
        severity,
        confidence,
        remediation,
        xai_explanations,
        float(anomaly_score),
    ))
    threat_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return threat_id

def get_threats(analysis_id=None, limit=200):
    conn = get_connection()
    cursor = conn.cursor()
    if analysis_id is not None:
        cursor.execute("SELECT * FROM detected_threats WHERE analysis_id = ? ORDER BY timestamp DESC, id DESC LIMIT ?", (analysis_id, limit))
    else:
        cursor.execute("SELECT * FROM detected_threats ORDER BY id DESC LIMIT ?", (limit,))
    rows = cursor.fetchall()
    conn.close()
    return rows

def get_kpis(analysis_id=None):
    conn = get_connection()
    cursor = conn.cursor()

    if analysis_id is not None:
        cursor.execute("SELECT total_logs, risk_score, processing_ms FROM analyses_history WHERE id = ?", (analysis_id,))
        run_row = cursor.fetchone()
        total_logs = run_row["total_logs"] if run_row else 0
        avg_risk = run_row["risk_score"] if run_row else 0.0
        avg_processing_ms = run_row["processing_ms"] if run_row and "processing_ms" in run_row.keys() else 0.0

        cursor.execute("SELECT COUNT(*) FROM detected_threats WHERE analysis_id = ?", (analysis_id,))
        total_anomalies = cursor.fetchone()[0] or 0

        cursor.execute("SELECT AVG(confidence) FROM detected_threats WHERE analysis_id = ?", (analysis_id,))
        avg_confidence = cursor.fetchone()[0] or 0.0

        cursor.execute("SELECT COUNT(*) FROM detected_threats WHERE analysis_id = ? AND status = 'Open'", (analysis_id,))
        open_threats = cursor.fetchone()[0] or 0
    else:
        cursor.execute("SELECT SUM(total_logs) FROM analyses_history")
        total_logs = cursor.fetchone()[0] or 0

        cursor.execute("SELECT COUNT(*) FROM detected_threats")
        total_anomalies = cursor.fetchone()[0] or 0

        cursor.execute("SELECT AVG(risk_score) FROM analyses_history")
        avg_risk = cursor.fetchone()[0] or 0.0

        cursor.execute("SELECT AVG(processing_ms) FROM analyses_history WHERE processing_ms > 0")
        avg_processing_ms = cursor.fetchone()[0] or 0.0

        cursor.execute("SELECT AVG(confidence) FROM detected_threats")
        avg_confidence = cursor.fetchone()[0] or 0.0

        cursor.execute("SELECT COUNT(*) FROM detected_threats WHERE status = 'Open'")
        open_threats = cursor.fetchone()[0] or 0

    conn.close()
    return {
        "total_logs": total_logs,
        "total_anomalies": total_anomalies,
        "avg_risk": round(float(avg_risk), 2),
        "avg_confidence": round(float(avg_confidence), 1),
        "open_threats": open_threats,
        "avg_processing_ms": round(float(avg_processing_ms), 2),
    }

def update_threat_status(threat_id, new_status, analyst_name):
    conn = get_connection()
    cursor = conn.cursor()
    
    # Fetch current threat details for the audit log
    cursor.execute("SELECT ip_address, threat_type FROM detected_threats WHERE id = ?", (threat_id,))
    threat = cursor.fetchone()
    if not threat:
        conn.close()
        return False
        
    cursor.execute("UPDATE detected_threats SET status = ? WHERE id = ?", (new_status, threat_id))
    conn.commit()
    
    details = f"Threat #{threat_id} ({threat['threat_type']} from IP {threat['ip_address']}) status set to '{new_status}'."
    log_action(analyst_name, "UPDATE_THREAT", details)
    conn.close()
    return True

# Settings Management
def get_setting(key, default_value=None):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT value FROM settings WHERE key = ?", (key,))
    row = cursor.fetchone()
    conn.close()
    if row:
        return row["value"]
    return default_value

def save_setting(key, value, username="system"):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (key, str(value)))
    conn.commit()
    log_action(username, "CHANGE_SETTING", f"Setting '{key}' modified to '{value}'.")
    conn.close()

# Initialize DB on import to ensure directories and files exist
init_db()
