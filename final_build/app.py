from flask import Flask, render_template, request, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3, os
from datetime import datetime
from functools import wraps

app = Flask(__name__)
app.secret_key = 'medisecret2024xk9'

# ── absolute DB path ──────────────────────────────────────────────────────────
DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'medical.db')

# ── DB helpers ────────────────────────────────────────────────────────────────
def get_db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with get_db() as db:
        db.executescript('''
            CREATE TABLE IF NOT EXISTS users (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                name       TEXT NOT NULL,
                email      TEXT UNIQUE NOT NULL,
                password   TEXT NOT NULL,
                role       TEXT DEFAULT 'nurse',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS patients (
                id                INTEGER PRIMARY KEY AUTOINCREMENT,
                patient_id        TEXT UNIQUE NOT NULL,
                name              TEXT NOT NULL,
                dob               TEXT,
                age               INTEGER,
                gender            TEXT,
                blood_group       TEXT,
                phone             TEXT,
                email             TEXT,
                address           TEXT,
                allergies         TEXT,
                emergency_contact TEXT,
                created_by        INTEGER,
                created_at        TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(created_by) REFERENCES users(id)
            );
            CREATE TABLE IF NOT EXISTS records (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                patient_id   TEXT NOT NULL,
                visit_date   TEXT DEFAULT CURRENT_TIMESTAMP,
                diagnosis    TEXT,
                symptoms     TEXT,
                prescription TEXT,
                notes        TEXT,
                doctor_id    INTEGER,
                FOREIGN KEY(patient_id) REFERENCES patients(patient_id),
                FOREIGN KEY(doctor_id)  REFERENCES users(id)
            );
            CREATE TABLE IF NOT EXISTS contacts (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                name         TEXT,
                email        TEXT,
                phone        TEXT,
                message      TEXT,
                doctor_id    INTEGER,
                patient_id   TEXT,
                status       TEXT DEFAULT 'pending',
                submitted_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(doctor_id) REFERENCES users(id)
            );
            CREATE TABLE IF NOT EXISTS patient_accounts (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                patient_id TEXT UNIQUE NOT NULL,
                email      TEXT UNIQUE NOT NULL,
                password   TEXT NOT NULL,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(patient_id) REFERENCES patients(patient_id)
            );
        ''')

        # seed default admin only
        existing = db.execute("SELECT COUNT(*) as c FROM users").fetchone()['c']
        if existing == 0:
            db.execute(
                "INSERT INTO users (name,email,password,role) VALUES (?,?,?,?)",
                ('Dr. Admin', 'admin@medi.com', generate_password_hash('admin123'), 'admin')
            )
        db.commit()

init_db()


# ── context processor — pending count badge on all pages ─────────────────────
@app.context_processor
def inject_pending_count():
    pending_count = 0
    if session.get('user_role') in ('doctor', 'admin'):
        try:
            db = get_db()
            if session.get('user_role') == 'admin':
                pending_count = db.execute(
                    "SELECT COUNT(*) as c FROM contacts WHERE status='pending'"
                ).fetchone()['c']
            else:
                pending_count = db.execute(
                    "SELECT COUNT(*) as c FROM contacts WHERE doctor_id=? AND status='pending'",
                    (session.get('user_id'),)
                ).fetchone()['c']
        except:
            pending_count = 0
    return dict(pending_count=pending_count)


# ══════════════════════════════════════════════════════════════════════════════
# DECORATORS
# ══════════════════════════════════════════════════════════════════════════════

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please login first.', 'error')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated

def doctor_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please login first.', 'error')
            return redirect(url_for('login'))
        if session.get('user_role') not in ('doctor', 'admin'):
            flash('Access denied. Doctors and Admins only.', 'error')
            return redirect(url_for('dashboard'))
        return f(*args, **kwargs)
    return decorated

def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please login first.', 'error')
            return redirect(url_for('login'))
        if session.get('user_role') != 'admin':
            flash('Access denied. Admins only.', 'error')
            return redirect(url_for('dashboard'))
        return f(*args, **kwargs)
    return decorated

def patient_login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'patient_account_id' not in session:
            flash('Please login as a patient first.', 'error')
            return redirect(url_for('patient_login'))
        return f(*args, **kwargs)
    return decorated


# ══════════════════════════════════════════════════════════════════════════════
# STAFF AUTH ROUTES
# ══════════════════════════════════════════════════════════════════════════════

@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    if 'patient_account_id' in session:
        return redirect(url_for('patient_portal'))
    return redirect(url_for('login'))

@app.route('/login', methods=['GET','POST'])
def login():
    if request.method == 'POST':
        email = request.form['email']
        pw    = request.form['password']
        db    = get_db()
        user  = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if user and check_password_hash(user['password'], pw):
            session['user_id']   = user['id']
            session['user_name'] = user['name']
            session['user_role'] = user['role']
            flash(f"Welcome, {user['name']}! Logged in as {user['role'].capitalize()}.", 'success')
            return redirect(url_for('dashboard'))
        flash('Invalid credentials.', 'error')
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


# ══════════════════════════════════════════════════════════════════════════════
# ADMIN — MANAGE STAFF ACCOUNTS
# ══════════════════════════════════════════════════════════════════════════════

@app.route('/admin/staff')
@admin_required
def manage_staff():
    db    = get_db()
    staff = db.execute(
        "SELECT * FROM users ORDER BY role, name"
    ).fetchall()
    return render_template('manage_staff.html', staff=staff)

@app.route('/admin/staff/add', methods=['GET','POST'])
@admin_required
def add_staff():
    if request.method == 'POST':
        name  = request.form['name'].strip()
        email = request.form['email'].strip()
        pw    = generate_password_hash(request.form['password'])
        role  = request.form['role']
        try:
            with get_db() as db:
                db.execute(
                    "INSERT INTO users (name,email,password,role) VALUES (?,?,?,?)",
                    (name, email, pw, role)
                )
                db.commit()
            flash(f'Staff account created for {name}.', 'success')
            return redirect(url_for('manage_staff'))
        except sqlite3.IntegrityError:
            flash('Email already registered.', 'error')
    return render_template('add_staff.html')

@app.route('/admin/staff/<int:uid>/delete', methods=['POST'])
@admin_required
def delete_staff(uid):
    if uid == session['user_id']:
        flash('You cannot delete your own account.', 'error')
        return redirect(url_for('manage_staff'))
    with get_db() as db:
        db.execute("DELETE FROM users WHERE id=?", (uid,))
        db.commit()
    flash('Staff account deleted.', 'success')
    return redirect(url_for('manage_staff'))


# ══════════════════════════════════════════════════════════════════════════════
# PATIENT AUTH ROUTES (separate from staff)
# ══════════════════════════════════════════════════════════════════════════════

@app.route('/patient-login', methods=['GET','POST'])
def patient_login():
    if request.method == 'POST':
        email = request.form['email'].strip()
        pw    = request.form['password']
        db    = get_db()
        acct  = db.execute(
            "SELECT pa.*, p.name as patient_name FROM patient_accounts pa JOIN patients p ON pa.patient_id=p.patient_id WHERE pa.email=?",
            (email,)
        ).fetchone()
        if acct and check_password_hash(acct['password'], pw):
            session['patient_account_id'] = acct['id']
            session['patient_id']         = acct['patient_id']
            session['patient_name']        = acct['patient_name']
            flash(f"Welcome, {acct['patient_name']}!", 'success')
            return redirect(url_for('patient_portal'))
        flash('Invalid email or password.', 'error')
    return render_template('patient_login.html')

@app.route('/patient-register', methods=['GET','POST'])
def patient_register():
    if request.method == 'POST':
        patient_id = request.form['patient_id'].strip().upper()
        email      = request.form['email'].strip()
        pw         = generate_password_hash(request.form['password'])
        db         = get_db()

        # check patient_id exists in patients table
        patient = db.execute(
            "SELECT * FROM patients WHERE patient_id=?", (patient_id,)
        ).fetchone()

        if not patient:
            flash('Patient ID not found. Please check with your doctor or admin.', 'error')
            return render_template('patient_register.html')

        # check not already registered
        existing = db.execute(
            "SELECT id FROM patient_accounts WHERE patient_id=?", (patient_id,)
        ).fetchone()
        if existing:
            flash('This Patient ID already has an account. Please login.', 'error')
            return redirect(url_for('patient_login'))

        try:
            with get_db() as db2:
                db2.execute(
                    "INSERT INTO patient_accounts (patient_id,email,password) VALUES (?,?,?)",
                    (patient_id, email, pw)
                )
                db2.commit()
            flash('Account created! You can now login.', 'success')
            return redirect(url_for('patient_login'))
        except sqlite3.IntegrityError:
            flash('Email already in use. Try another.', 'error')

    return render_template('patient_register.html')

@app.route('/patient-logout')
def patient_logout():
    session.clear()
    return redirect(url_for('patient_login'))


# ══════════════════════════════════════════════════════════════════════════════
# PATIENT PORTAL
# ══════════════════════════════════════════════════════════════════════════════

@app.route('/patient/portal')
@patient_login_required
def patient_portal():
    db      = get_db()
    pid     = session['patient_id']
    patient = db.execute(
        "SELECT * FROM patients WHERE patient_id=?", (pid,)
    ).fetchone()
    records = db.execute(
        """SELECT r.*, u.name as doctor_name
           FROM records r
           LEFT JOIN users u ON r.doctor_id=u.id
           WHERE r.patient_id=?
           ORDER BY r.visit_date DESC""",
        (pid,)
    ).fetchall()
    appointments = db.execute(
        """SELECT c.*, u.name as doctor_name
           FROM contacts c
           LEFT JOIN users u ON c.doctor_id=u.id
           WHERE c.patient_id=?
           ORDER BY c.submitted_at DESC""",
        (pid,)
    ).fetchall()
    return render_template('patient_portal.html',
                           patient=patient,
                           records=records,
                           appointments=appointments)

@app.route('/patient/book-appointment', methods=['GET','POST'])
@patient_login_required
def book_appointment():
    db      = get_db()
    doctors = db.execute(
        "SELECT id, name FROM users WHERE role IN ('doctor','admin') ORDER BY name"
    ).fetchall()

    if request.method == 'POST':
        doctor_id = request.form.get('doctor_id')
        message   = request.form['message'].strip()
        pid       = session['patient_id']

        # get patient details for name/email/phone
        patient = db.execute(
            "SELECT * FROM patients WHERE patient_id=?", (pid,)
        ).fetchone()

        with get_db() as db2:
            db2.execute(
                """INSERT INTO contacts
                   (name, email, phone, message, doctor_id, patient_id, status)
                   VALUES (?,?,?,?,?,?,'pending')""",
                (patient['name'], patient['email'] or '',
                 patient['phone'] or '', message, doctor_id, pid)
            )
            db2.commit()
        flash('Appointment request sent successfully!', 'success')
        return redirect(url_for('patient_portal'))

    return render_template('book_appointment.html', doctors=doctors)


# ══════════════════════════════════════════════════════════════════════════════
# DASHBOARD
# ══════════════════════════════════════════════════════════════════════════════

@app.route('/dashboard')
@login_required
def dashboard():
    db = get_db()
    stats = {
        'patients': db.execute("SELECT COUNT(*) as c FROM patients").fetchone()['c'],
        'records':  db.execute("SELECT COUNT(*) as c FROM records").fetchone()['c'],
        'doctors':  db.execute("SELECT COUNT(*) as c FROM users").fetchone()['c'],
        'contacts': db.execute("SELECT COUNT(*) as c FROM contacts").fetchone()['c'],
    }
    recent = db.execute(
        "SELECT p.name, p.blood_group, p.gender, p.patient_id, p.created_at FROM patients p ORDER BY p.created_at DESC LIMIT 5"
    ).fetchall()
    recent_records = db.execute(
        "SELECT r.visit_date, r.diagnosis, p.name, r.patient_id FROM records r JOIN patients p ON r.patient_id=p.patient_id ORDER BY r.visit_date DESC LIMIT 5"
    ).fetchall()
    pending_count = 0
    if session.get('user_role') == 'admin':
        pending_count = db.execute("SELECT COUNT(*) as c FROM contacts WHERE status='pending'").fetchone()['c']
    elif session.get('user_role') == 'doctor':
        pending_count = db.execute("SELECT COUNT(*) as c FROM contacts WHERE doctor_id=? AND status='pending'", (session['user_id'],)).fetchone()['c']
    return render_template('dashboard.html', stats=stats, recent=recent,
                           recent_records=recent_records, pending_count=pending_count)


# ══════════════════════════════════════════════════════════════════════════════
# PATIENTS
# ══════════════════════════════════════════════════════════════════════════════

@app.route('/patients')
@login_required
def patients():
    q  = request.args.get('q','')
    bg = request.args.get('blood_group','')
    db = get_db()
    query  = "SELECT * FROM patients WHERE 1=1"
    params = []
    if q:
        query  += " AND (name LIKE ? OR patient_id LIKE ? OR phone LIKE ?)"
        params += [f'%{q}%', f'%{q}%', f'%{q}%']
    if bg:
        query  += " AND blood_group=?"
        params.append(bg)
    query += " ORDER BY created_at DESC"
    all_patients = db.execute(query, params).fetchall()
    return render_template('patients.html', patients=all_patients, q=q, bg=bg)

@app.route('/patients/add', methods=['GET','POST'])
@admin_required
def add_patient():
    if request.method == 'POST':
        import random, string
        pid = 'PT' + ''.join(random.choices(string.digits, k=6))
        with get_db() as db:
            db.execute(
                '''INSERT INTO patients
                   (patient_id,name,dob,age,gender,blood_group,phone,email,
                    address,allergies,emergency_contact,created_by)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)''',
                (pid, request.form['name'], request.form['dob'],
                 request.form['age'], request.form['gender'],
                 request.form['blood_group'], request.form['phone'],
                 request.form['email'], request.form['address'],
                 request.form['allergies'], request.form['emergency_contact'],
                 session['user_id'])
            )
            db.commit()
        flash(f'Patient added! ID: {pid}. Give this ID to the patient so they can register their account.', 'success')
        return redirect(url_for('patients'))
    return render_template('add_patient.html')

@app.route('/patients/<pid>')
@login_required
def patient_detail(pid):
    db      = get_db()
    patient = db.execute("SELECT * FROM patients WHERE patient_id=?", (pid,)).fetchone()
    if not patient:
        flash('Patient not found.', 'error')
        return redirect(url_for('patients'))
    records = db.execute(
        "SELECT r.*, u.name as doctor_name FROM records r LEFT JOIN users u ON r.doctor_id=u.id WHERE r.patient_id=? ORDER BY r.visit_date DESC",
        (pid,)
    ).fetchall()
    return render_template('patient_detail.html', patient=patient, records=records)

@app.route('/patients/<pid>/delete', methods=['POST'])
@admin_required
def delete_patient(pid):
    with get_db() as db:
        db.execute("DELETE FROM records          WHERE patient_id=?", (pid,))
        db.execute("DELETE FROM contacts         WHERE patient_id=?", (pid,))
        db.execute("DELETE FROM patient_accounts WHERE patient_id=?", (pid,))
        db.execute("DELETE FROM patients         WHERE patient_id=?", (pid,))
        db.commit()
    flash('Patient and all related data deleted.', 'success')
    return redirect(url_for('patients'))


# ══════════════════════════════════════════════════════════════════════════════
# RECORDS
# ══════════════════════════════════════════════════════════════════════════════

@app.route('/records/add/<pid>', methods=['GET','POST'])
@doctor_required
def add_record(pid):
    db      = get_db()
    patient = db.execute("SELECT * FROM patients WHERE patient_id=?", (pid,)).fetchone()
    if not patient:
        flash('Patient not found.', 'error')
        return redirect(url_for('patients'))
    if request.method == 'POST':
        with get_db() as db2:
            db2.execute(
                '''INSERT INTO records
                   (patient_id,visit_date,diagnosis,symptoms,prescription,notes,doctor_id)
                   VALUES (?,?,?,?,?,?,?)''',
                (pid, datetime.now().strftime('%Y-%m-%d %H:%M'),
                 request.form['diagnosis'], request.form['symptoms'],
                 request.form['prescription'], request.form['notes'],
                 session['user_id'])
            )
            db2.commit()
        flash('Record added.', 'success')
        return redirect(url_for('patient_detail', pid=pid))
    return render_template('add_record.html', patient=patient)


# ══════════════════════════════════════════════════════════════════════════════
# APPOINTMENTS
# ══════════════════════════════════════════════════════════════════════════════

@app.route('/appointments')
@doctor_required
def appointments():
    db     = get_db()
    status = request.args.get('status', 'all')
    base   = '''
        SELECT c.*, u.name as doctor_name
        FROM contacts c
        LEFT JOIN users u ON c.doctor_id = u.id
        WHERE 1=1
    '''
    params = []
    if session.get('user_role') == 'doctor':
        base   += " AND c.doctor_id=?"
        params.append(session['user_id'])
    if status != 'all':
        base   += " AND c.status=?"
        params.append(status)
    base += " ORDER BY c.submitted_at DESC"
    all_appointments = db.execute(base, params).fetchall()

    if session.get('user_role') == 'admin':
        counts = {
            'all':      db.execute("SELECT COUNT(*) as c FROM contacts").fetchone()['c'],
            'pending':  db.execute("SELECT COUNT(*) as c FROM contacts WHERE status='pending'").fetchone()['c'],
            'accepted': db.execute("SELECT COUNT(*) as c FROM contacts WHERE status='accepted'").fetchone()['c'],
            'done':     db.execute("SELECT COUNT(*) as c FROM contacts WHERE status='done'").fetchone()['c'],
        }
    else:
        counts = {
            'all':      db.execute("SELECT COUNT(*) as c FROM contacts WHERE doctor_id=?", (session['user_id'],)).fetchone()['c'],
            'pending':  db.execute("SELECT COUNT(*) as c FROM contacts WHERE doctor_id=? AND status='pending'", (session['user_id'],)).fetchone()['c'],
            'accepted': db.execute("SELECT COUNT(*) as c FROM contacts WHERE doctor_id=? AND status='accepted'", (session['user_id'],)).fetchone()['c'],
            'done':     db.execute("SELECT COUNT(*) as c FROM contacts WHERE doctor_id=? AND status='done'", (session['user_id'],)).fetchone()['c'],
        }
    return render_template('appointments.html', appointments=all_appointments,
                           status=status, counts=counts)

@app.route('/appointments/<int:appt_id>/accept', methods=['POST'])
@doctor_required
def accept_appointment(appt_id):
    db   = get_db()
    appt = db.execute("SELECT * FROM contacts WHERE id=?", (appt_id,)).fetchone()
    if session.get('user_role') == 'doctor' and appt['doctor_id'] != session['user_id']:
        flash('Access denied.', 'error')
        return redirect(url_for('appointments'))
    with get_db() as db2:
        db2.execute("UPDATE contacts SET status='accepted' WHERE id=?", (appt_id,))
        db2.commit()
    flash('Appointment accepted!', 'success')
    return redirect(url_for('appointments'))

@app.route('/appointments/<int:appt_id>/done', methods=['POST'])
@doctor_required
def done_appointment(appt_id):
    db   = get_db()
    appt = db.execute("SELECT * FROM contacts WHERE id=?", (appt_id,)).fetchone()
    if appt['status'] != 'accepted':
        flash('Please accept the appointment first.', 'error')
        return redirect(url_for('appointments'))
    if session.get('user_role') == 'doctor' and appt['doctor_id'] != session['user_id']:
        flash('Access denied.', 'error')
        return redirect(url_for('appointments'))
    with get_db() as db2:
        db2.execute("UPDATE contacts SET status='done' WHERE id=?", (appt_id,))
        db2.commit()
    flash('Appointment marked as done!', 'success')
    return redirect(url_for('appointments'))

@app.route('/appointments/<int:appt_id>/delete', methods=['POST'])
@admin_required
def delete_appointment(appt_id):
    with get_db() as db:
        db.execute("DELETE FROM contacts WHERE id=?", (appt_id,))
        db.commit()
    flash('Appointment deleted.', 'success')
    return redirect(url_for('appointments'))


# needed for PythonAnywhere
application = app

if __name__ == '__main__':
    app.run(debug=False)
