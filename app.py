import streamlit as st
import pyotp
import qrcode
from io import BytesIO
import time
import math
import struct
import wave
import base64
import pandas as pd
import random
import database as db

# --- Audio Beep Generator (Multiple Severities) ---
def generate_beep(duration_sec, freq_hz, volume=0.5):
    sample_rate = 44100
    buf = BytesIO()
    with wave.open(buf, 'wb') as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        for i in range(int(sample_rate * duration_sec)):
            value = int(volume * 32767.0 * math.sin(freq_hz * math.pi * 2 * i / sample_rate))
            data = struct.pack('<h', value)
            wf.writeframesraw(data)
    return base64.b64encode(buf.getvalue()).decode('utf-8')

def play_alarm(severity="Info"):
    if severity == "Info":
        b64_audio = generate_beep(0.2, 800.0)
    elif severity == "Warning":
        b64_audio = generate_beep(0.5, 1000.0)
    elif severity == "Critical":
        # Longer frequency for critical alarm
        b64_audio = generate_beep(1.5, 1200.0) 
    else:
        b64_audio = generate_beep(0.5, 600.0)
        
    audio_html = f"""
        <audio autoplay style="display:none">
            <source src="data:audio/wav;base64,{b64_audio}" type="audio/wav">
        </audio>
    """
    st.components.v1.html(audio_html, height=0, width=0)

# --- App Initialization ---
st.set_page_config(page_title="FraudCheck Pro Enterprise", page_icon="🛡️", layout="wide")
db.init_db()
db.seed_users()

# --- State Management ---
if 'logged_in' not in st.session_state:
    st.session_state['logged_in'] = False
if 'current_user' not in st.session_state:
    st.session_state['current_user'] = None
if 'login_attempts' not in st.session_state:
    st.session_state['login_attempts'] = 0
if 'lockout_time' not in st.session_state:
    st.session_state['lockout_time'] = 0
if 'pending_2fa_user' not in st.session_state:
    st.session_state['pending_2fa_user'] = None
if 'captcha_num1' not in st.session_state:
    st.session_state['captcha_num1'] = random.randint(1, 10)
if 'captcha_num2' not in st.session_state:
    st.session_state['captcha_num2'] = random.randint(1, 10)
if 'alarm_severity' not in st.session_state:
    st.session_state['alarm_severity'] = None

MAX_ATTEMPTS = 3
LOCKOUT_DURATION = 30

def check_lockout():
    if st.session_state['lockout_time'] > time.time():
        remaining = int(st.session_state['lockout_time'] - time.time())
        st.error(f"🚨 INTRUDER DETECTED! Account locked. Try again in {remaining} seconds.")
        play_alarm("Critical")
        return True
    elif st.session_state['lockout_time'] > 0:
        st.session_state['lockout_time'] = 0
        st.session_state['login_attempts'] = 0
    return False

# Trigger any pending global alarms immediately
if st.session_state['alarm_severity']:
    play_alarm(st.session_state['alarm_severity'])
    st.session_state['alarm_severity'] = None

# --- Main App Logic ---

if not st.session_state['logged_in'] and st.session_state['pending_2fa_user'] is None:
    # --- 1. LOGIN MODULE (with Captcha) ---
    st.title("🛡️ FraudCheck Pro Enterprise Login")
    
    if check_lockout():
        st.stop()
        
    with st.form("login_form"):
        username = st.text_input("Username")
        password = st.text_input("Password", type="password")  # Masked input
        
        c1, c2 = st.columns([1, 4])
        with c1:
            st.write(f"**CAPTCHA**: {st.session_state['captcha_num1']} + {st.session_state['captcha_num2']} = ?")
        with c2:
            captcha_answer = st.text_input("Answer", type="default")
            
        submit_btn = st.form_submit_button("Proceed to 2FA")
        
        if submit_btn:
            try:
                ans = int(captcha_answer)
                if ans != (st.session_state['captcha_num1'] + st.session_state['captcha_num2']):
                    st.error("Incorrect CAPTCHA.")
                    st.stop()
            except ValueError:
                st.error("Please enter a valid CAPTCHA number.")
                st.stop()
                
            user = db.get_user(username)
            if user and db.verify_password(user['password_hash'], password):
                st.session_state['pending_2fa_user'] = dict(user)
                st.session_state['login_attempts'] = 0
                st.success("Credentials validated. Proceeding to 2FA.")
                st.rerun()
            else:
                st.session_state['login_attempts'] += 1
                attempts_left = MAX_ATTEMPTS - st.session_state['login_attempts']
                db.log_event("LOGIN_ATTEMPT", "Warning", f"Failed attempt for {username}")
                if attempts_left > 0:
                    st.warning(f"Invalid credentials. {attempts_left} attempts remaining.")
                else:
                    st.session_state['lockout_time'] = time.time() + LOCKOUT_DURATION
                    db.log_event("LOGIN_ATTEMPT", "Critical", f"Account lockout triggered for {username}")
                    st.session_state['alarm_severity'] = "Critical"
                    st.rerun()

elif not st.session_state['logged_in'] and st.session_state['pending_2fa_user'] is not None:
    # --- 2. 2FA MODULE ---
    st.subheader("Two-Factor Authentication (2FA)")
    user = st.session_state['pending_2fa_user']
    
    totp = pyotp.TOTP(user['totp_secret'])
    provisioning_uri = totp.provisioning_uri(name=f"{user['username']}@fraudcheck.local", issuer_name="FraudCheck Pro Enterprise")
    
    qr = qrcode.QRCode(version=1, box_size=5, border=5)
    qr.add_data(provisioning_uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    
    buf = BytesIO()
    img.save(buf, format="PNG")
    
    col1, col2 = st.columns(2)
    with col1:
        st.image(buf, caption="Scan with Authenticator App")
    with col2:
        st.info("For testing, here is your dynamically generated 6-digit code:")
        current_code = totp.now()
        st.code(current_code, language=None)
        
    code_input = st.text_input("Enter 6-digit 2FA code:")
    
    c1, c2 = st.columns(2)
    with c1:
        if st.button("Verify code"):
            if totp.verify(code_input):
                st.session_state['logged_in'] = True
                st.session_state['current_user'] = user
                st.session_state['pending_2fa_user'] = None
                db.log_event("LOGIN_SUCCESS", "Info", f"Successful login for {user['username']}", user['id'])
                st.success("2FA verified successfully!")
                st.rerun()
            else:
                st.error("Invalid 2FA code. Please try again.")
                db.log_event("LOGIN_ATTEMPT", "Warning", f"Failed 2FA for {user['username']}")
    with c2:
        if st.button("Cancel"):
            st.session_state['pending_2fa_user'] = None
            st.rerun()

else:
    # --- 3. MAIN APPLICATION DASHBOARD ---
    user = st.session_state['current_user']
    st.sidebar.title(f"Logged in as: {user['username']} \nRole: ({user['role'].upper()})")
    if st.sidebar.button("Log out"):
        db.log_event("LOGOUT", "Info", f"{user['username']} logged out", user['id'])
        st.session_state['logged_in'] = False
        st.session_state['pending_2fa_user'] = None
        st.session_state['current_user'] = None
        # reset captcha just in case
        st.session_state['captcha_num1'] = random.randint(1, 10)
        st.session_state['captcha_num2'] = random.randint(1, 10)
        st.rerun()

    tabs = st.tabs(["📊 Live Dashboard", "🔍 Audit Trail", "💸 Simulate Transaction"])
    
    with tabs[2]:
        if user['role'] == 'admin':
            st.subheader("Simulate Wire Transfer")
            with st.form("tx_form", clear_on_submit=False):
                sender = st.text_input("Sender Name")
                amount = st.number_input("Amount ($)", min_value=0.0, step=10.0, value=100.0)
                memo = st.text_input("Transfer Memo")
                submitted = st.form_submit_button("Submit Transfer")
            
            if submitted:
                fake_keywords = ['urgent', 'lottery', 'verify', 'win', 'prize', 'recovery']
                memo_lower = memo.lower()
                
                is_suspicious = False
                reasons = []
                
                if amount > 5000:
                    is_suspicious = True
                    reasons.append(f"High amount alert (${amount:,.2f})")
                
                for word in fake_keywords:
                    if word in memo_lower:
                        is_suspicious = True
                        reasons.append(f"Suspicious keyword '{word}' detected")
                
                status = "Blocked 🚫" if is_suspicious else "Approved ✅"
                db.insert_transaction(sender, amount, memo, is_suspicious, status)
                db.log_event("TRANSACTION", "Warning" if is_suspicious else "Info", 
                             f"Simulated transaction '{memo}' for ${amount:,.2f}. Status: {status}")
                
                if is_suspicious:
                    st.error("🚨 FAKE ALERT DETECTED! This transaction has been blocked.")
                    for r in reasons:
                        st.write("-", r)
                    # Trigger Critical Alarm
                    play_alarm("Critical")
                else:
                    st.success("Transaction Approved.")
        else:
            st.warning("You do not have permission to simulate transactions (Admin only).")
            
    with tabs[1]:
        st.subheader("System Audit Logs (Real-time)")
        @st.fragment(run_every=3)
        def render_audit_logs():
            logs = db.get_all_audit_logs()
            if logs:
                df = pd.DataFrame(logs)
                df = df[['timestamp', 'event_type', 'severity', 'description']]
                st.dataframe(df, use_container_width=True, hide_index=True)
            else:
                st.info("No audit logs found.")
        render_audit_logs()

    with tabs[0]:
        st.subheader("Real-time Fraud Alert Dashboard")
        
        @st.fragment(run_every=3)
        def render_dashboard():
            txs = db.get_all_transactions()
            logs = db.get_all_audit_logs()
            
            sus_count = sum(1 for t in txs if t['is_suspicious'])
            safe_count = len(txs) - sus_count
            
            col1, col2, col3 = st.columns(3)
            col1.metric("Total Transactions", len(txs))
            col2.metric("Suspicious Blocked", sus_count)
            col3.metric("Normal Approved", safe_count)
            
            st.markdown("### Outstanding Alerts")
            suspicious_txs = [t for t in txs if t['is_suspicious'] and t['status'] == "Blocked 🚫"]
            
            if suspicious_txs:
                st.error(f"{len(suspicious_txs)} unresolved alerts require attention!", icon="🚨")
                for tx in suspicious_txs:
                    with st.expander(f"Alert: ${tx['amount']:,.2f} from {tx['sender']} at {tx['timestamp']}"):
                        st.write(f"**Memo:** {tx['memo']}")
                        if user['role'] == 'admin':
                            # To use buttons inside fragment, they rerun the fragment.
                            if st.button("Acknowledge / Dismiss", key=f"ack_{tx['id']}"):
                                db.update_transaction_status(tx['id'], "Acknowledged ✅")
                                db.log_event("ALERT_ACK", "Info", f"Alert {tx['id']} acknowledged by {user['username']}", user['id'])
                                st.rerun()
                        else:
                            st.write("*Admin action required to dismiss.*")
            else:
                st.success("No outstanding alerts at this time.")
                
            if logs:
                st.markdown("### Audit Event Frequency by Severity")
                df = pd.DataFrame(logs)
                if 'severity' in df.columns:
                    severity_counts = df['severity'].value_counts()
                    st.bar_chart(severity_counts, color="#ff4b4b")
                
        render_dashboard()
