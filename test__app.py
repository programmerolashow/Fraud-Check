import database as db
import os
import bcrypt

print("Initializing DB...")
db.init_db()
db.seed_users()

print("1. DB File generated:", os.path.exists('fraudcheck.db'))

admin = db.get_user('admin')
if admin:
    print("2. Admin found!")
    # Test valid password
    valid = db.verify_password(admin['password_hash'], 'password123')
    print("   Admin valid password check:", valid)
    
    # Test invalid password
    invalid = not db.verify_password(admin['password_hash'], 'wrongpassword')
    print("   Admin invalid password check:", invalid)
    
else:
    print("2. Admin NOT found!")


auditor = db.get_user('auditor')
if auditor:
    print("3. Auditor role correctly assigned:", auditor['role'] == 'auditor')

# Add a fake login attempt
db.log_event("LOGIN_ATTEMPT", "Warning", "Failed attempt for admin")

# Insert a fraudulent transaction
db.insert_transaction("Bad Guy", 10000, "urgent account recovery", True, "Blocked 🚫")
print("4. Fraudulent transaction inserted.")

# Fetch audit logs and transactions
logs = db.get_all_audit_logs()
print(f"   Audit logs count: {len(logs)}")
txs = db.get_all_transactions()
print(f"   Transactions count: {len(txs)}")

# Acknowledge the alert
if len(txs) > 0:
    bad_tx = txs[0]
    db.update_transaction_status(bad_tx['id'], "Acknowledged ✅")
    print(f"5. Transaction {bad_tx['id']} status updated to: {db.get_all_transactions()[0]['status']}")
