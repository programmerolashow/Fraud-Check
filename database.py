import sqlite3
import bcrypt
import pyotp

DB_PATH = 'fraudcheck.db'

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with get_db() as conn:
        cursor = conn.cursor()
        
        # 1. Users Table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                totp_secret TEXT NOT NULL
            )
        ''')
        
        # 2. Transactions Table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS transactions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                sender TEXT NOT NULL,
                amount REAL NOT NULL,
                memo TEXT,
                is_suspicious BOOLEAN,
                status TEXT
            )
        ''')
        
        # 3. Audit Logs Table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                description TEXT NOT NULL,
                user_id INTEGER,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
        ''')
        
        conn.commit()

def seed_users():
    with get_db() as conn:
        cursor = conn.cursor()
        # Admin
        cursor.execute("SELECT id FROM users WHERE username='admin'")
        if not cursor.fetchone():
            hashed = bcrypt.hashpw(b"password123", bcrypt.gensalt()).decode('utf-8')
            totp = pyotp.random_base32()
            cursor.execute("INSERT INTO users (username, password_hash, role, totp_secret) VALUES (?, ?, ?, ?)",
                           ('admin', hashed, 'admin', totp))
            
        # Auditor
        cursor.execute("SELECT id FROM users WHERE username='auditor'")
        if not cursor.fetchone():
            hashed = bcrypt.hashpw(b"password123", bcrypt.gensalt()).decode('utf-8')
            totp = pyotp.random_base32()
            cursor.execute("INSERT INTO users (username, password_hash, role, totp_secret) VALUES (?, ?, ?, ?)",
                           ('auditor', hashed, 'auditor', totp))
        conn.commit()

def get_user(username):
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE username=?", (username,))
        return cursor.fetchone()

def log_event(event_type, severity, description, user_id=None):
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("INSERT INTO audit_logs (event_type, severity, description, user_id) VALUES (?, ?, ?, ?)",
                       (event_type, severity, description, user_id))
        conn.commit()

def insert_transaction(sender, amount, memo, is_suspicious, status):
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("INSERT INTO transactions (sender, amount, memo, is_suspicious, status) VALUES (?, ?, ?, ?, ?)",
                       (sender, amount, memo, is_suspicious, status))
        conn.commit()

def update_transaction_status(tx_id, status):
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE transactions SET status=? WHERE id=?", (status, tx_id))
        conn.commit()

def get_all_transactions():
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM transactions ORDER BY timestamp DESC")
        return [dict(row) for row in cursor.fetchall()]

def get_all_audit_logs():
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM audit_logs ORDER BY timestamp DESC")
        return [dict(row) for row in cursor.fetchall()]

def verify_password(stored_hash, provided_password):
    return bcrypt.checkpw(provided_password.encode('utf-8'), stored_hash.encode('utf-8'))
