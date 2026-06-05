from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlparse
import hashlib
import hmac
import html
import os
import sqlite3
from datetime import date, datetime


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "clinic.db")
SECRET_KEY = os.environ.get("MEDICARE_SECRET", "dev-only-change-this-secret")
AUTH_COOKIE = "medicare_auth"
DEFAULT_USERNAME = "admin"
DEFAULT_PASSWORD = "admin123"


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def execute_write(sql, params):
    # Centralize write transactions so save/edit/delete paths cannot drift.
    conn = db()
    try:
        conn.execute(sql, params)
        conn.commit()
    finally:
        conn.close()


def hash_password(password, salt=None):
    salt = salt or os.urandom(16).hex()
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120000)
    return f"{salt}${digest.hex()}"


def verify_password(password, stored):
    try:
        salt, digest = stored.split("$", 1)
    except ValueError:
        return False
    candidate = hash_password(password, salt).split("$", 1)[1]
    return hmac.compare_digest(candidate, digest)


def make_auth_cookie(user):
    payload = f'{user["username"]}|{user["role"]}'
    signature = hmac.new(SECRET_KEY.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}|{signature}"


def verify_auth_cookie(value):
    if not value:
        return None
    try:
        username, role, signature = unquote(value).split("|", 2)
    except ValueError:
        return None
    payload = f"{username}|{role}"
    expected = hmac.new(SECRET_KEY.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected):
        return None
    return {"username": username, "role": role}


def init_db():
    conn = db()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS patients (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            phone TEXT NOT NULL,
            age INTEGER NOT NULL,
            gender TEXT NOT NULL,
            blood_group TEXT,
            notes TEXT,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS appointments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            patient_id INTEGER NOT NULL,
            doctor TEXT NOT NULL,
            appointment_date TEXT NOT NULL,
            appointment_time TEXT NOT NULL,
            consultation_type TEXT NOT NULL,
            status TEXT NOT NULL,
            reason TEXT,
            FOREIGN KEY(patient_id) REFERENCES patients(id)
        );

        CREATE TABLE IF NOT EXISTS prescriptions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            patient_id INTEGER NOT NULL,
            doctor TEXT NOT NULL,
            diagnosis TEXT NOT NULL,
            medicines TEXT NOT NULL,
            advice TEXT,
            follow_up TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY(patient_id) REFERENCES patients(id)
        );
        """
    )

    user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if user_count == 0:
        conn.execute(
            """
            INSERT INTO users (username, password_hash, role, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (
                DEFAULT_USERNAME,
                hash_password(DEFAULT_PASSWORD),
                "Admin",
                datetime.now().strftime("%Y-%m-%d %H:%M"),
            ),
        )

    count = conn.execute("SELECT COUNT(*) FROM patients").fetchone()[0]
    if count == 0:
        now = datetime.now().strftime("%Y-%m-%d %H:%M")
        conn.execute(
            """
            INSERT INTO patients (name, phone, age, gender, blood_group, notes, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            ("Rahim Ahmed", "01700000001", 34, "Male", "B+", "Diabetes follow-up", now),
        )
        patient_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        conn.execute(
            """
            INSERT INTO appointments
            (patient_id, doctor, appointment_date, appointment_time, consultation_type, status, reason)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (patient_id, "Dr. Nadia Islam", date.today().isoformat(), "18:30", "Video", "Booked", "Sugar level review"),
        )
        conn.execute(
            """
            INSERT INTO prescriptions
            (patient_id, doctor, diagnosis, medicines, advice, follow_up, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                patient_id,
                "Dr. Nadia Islam",
                "Type 2 diabetes, stable",
                "Metformin 500mg - 1+0+1 after meal\nVitamin D - once weekly",
                "Walk 30 minutes daily and avoid sugary drinks.",
                "2026-06-20",
                now,
            ),
        )
    conn.commit()
    conn.close()


def esc(value):
    return html.escape(str(value or ""), quote=True)


def nav_link(label, href, current_path):
    active = ' class="active"' if href == current_path else ""
    return f'<a href="{href}"{active}>{label}</a>'


def flash(message=None):
    if not message:
        return ""
    kind, text = message
    return f'<div class="alert {esc(kind)}">{esc(text)}</div>'


def layout(title, body, current_path="/", user=None, message=None):
    user_box = ""
    if user:
        user_box = f"""
    <div class="user-box">
      <div><b>{esc(user["username"])}</b><small>{esc(user["role"])}</small></div>
      <form method="post" action="/logout"><button type="submit">Logout</button></form>
    </div>
        """
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{esc(title)} | MediCare Hub</title>
  <link rel="stylesheet" href="/static/style.css">
</head>
<body>
  <aside class="sidebar">
    <div class="brand">
      <span class="brand-mark">+</span>
      <div>
        <strong>MediCare Hub</strong>
        <small>Clinic OS</small>
      </div>
    </div>
    <nav>
      {nav_link("Dashboard", "/", current_path)}
      {nav_link("Patients", "/patients", current_path)}
      {nav_link("Appointments", "/appointments", current_path)}
      {nav_link("Prescriptions", "/prescriptions", current_path)}
    </nav>
    {user_box}
  </aside>
  <main class="shell">
    {flash(message)}
    {body}
  </main>
</body>
</html>"""


def login_page(message=None):
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Login | MediCare Hub</title>
  <link rel="stylesheet" href="/static/style.css">
</head>
<body class="auth-page">
  <main class="auth-shell">
    <form class="auth-card" method="post" action="/login">
      <div class="brand auth-brand">
        <span class="brand-mark">+</span>
        <div>
          <strong>MediCare Hub</strong>
          <small>Secure clinic workspace</small>
        </div>
      </div>
      {flash(message)}
      <label><span>Username</span><input type="text" name="username" required autofocus></label>
      <label><span>Password</span><input type="password" name="password" required></label>
      <button class="button primary" type="submit">Login</button>
      <p class="login-hint">Demo: admin / admin123</p>
    </form>
  </main>
</body>
</html>"""


def field(label, name, field_type="text", required=True, options=None, textarea=False):
    req = "required" if required else ""
    if options:
        opts = "".join(f'<option value="{esc(item)}">{esc(item)}</option>' for item in options)
        control = f'<select name="{name}" {req}>{opts}</select>'
    elif textarea:
        control = f'<textarea name="{name}" rows="4" {req}></textarea>'
    else:
        control = f'<input type="{field_type}" name="{name}" {req}>'
    return f'<label><span>{esc(label)}</span>{control}</label>'


def rows_to_options(rows):
    return "".join(f'<option value="{row["id"]}">{esc(row["name"])} - {esc(row["phone"])}</option>' for row in rows)


def authenticate(username, password):
    conn = db()
    user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    conn.close()
    if user and verify_password(password, user["password_hash"]):
        return {"username": user["username"], "role": user["role"]}
    return None


def patient_exists(patient_id):
    conn = db()
    exists = conn.execute("SELECT 1 FROM patients WHERE id = ?", (patient_id,)).fetchone() is not None
    conn.close()
    return exists


def required_value(form, name):
    return form.get(name, [""])[0].strip()


# Validators return cleaned payloads so write functions never re-parse raw form data.
def validate_patient(form):
    name = required_value(form, "name")
    phone = required_value(form, "phone")
    age_raw = required_value(form, "age")
    gender = required_value(form, "gender")
    blood_group = required_value(form, "blood_group")
    notes = required_value(form, "notes")
    if len(name) < 2:
        return False, "Patient name must be at least 2 characters.", None
    digits = "".join(ch for ch in phone if ch.isdigit())
    if len(digits) < 8:
        return False, "Phone number looks too short.", None
    try:
        age = int(age_raw)
    except ValueError:
        return False, "Age must be a number.", None
    if age < 0 or age > 120:
        return False, "Age must be between 0 and 120.", None
    if gender not in {"Male", "Female", "Other"}:
        return False, "Please choose a valid gender.", None
    return True, "Patient saved.", {
        "name": name,
        "phone": phone,
        "age": age,
        "gender": gender,
        "blood_group": blood_group,
        "notes": notes,
    }


def validate_appointment(form):
    patient_id = required_value(form, "patient_id")
    doctor = required_value(form, "doctor")
    appointment_date = required_value(form, "appointment_date")
    appointment_time = required_value(form, "appointment_time")
    consultation_type = required_value(form, "consultation_type")
    reason = required_value(form, "reason")
    if not patient_exists(patient_id):
        return False, "Choose a valid patient before booking.", None
    if len(doctor) < 2:
        return False, "Doctor name is required.", None
    try:
        parsed_date = datetime.strptime(appointment_date, "%Y-%m-%d").date()
    except ValueError:
        return False, "Choose a valid appointment date.", None
    if parsed_date < date.today():
        return False, "Appointment date cannot be in the past.", None
    try:
        datetime.strptime(appointment_time, "%H:%M")
    except ValueError:
        return False, "Choose a valid appointment time.", None
    if consultation_type not in {"Chamber", "Video", "Phone"}:
        return False, "Choose a valid consultation type.", None
    return True, "Appointment booked.", {
        "patient_id": int(patient_id),
        "doctor": doctor,
        "appointment_date": appointment_date,
        "appointment_time": appointment_time,
        "consultation_type": consultation_type,
        "reason": reason,
    }


def validate_prescription(form):
    patient_id = required_value(form, "patient_id")
    doctor = required_value(form, "doctor")
    diagnosis = required_value(form, "diagnosis")
    medicines = required_value(form, "medicines")
    advice = required_value(form, "advice")
    follow_up = required_value(form, "follow_up")
    if not patient_exists(patient_id):
        return False, "Choose a valid patient before creating a prescription.", None
    if len(doctor) < 2:
        return False, "Doctor name is required.", None
    if len(diagnosis) < 3:
        return False, "Diagnosis is too short.", None
    if len(medicines) < 3:
        return False, "Medicine plan is too short.", None
    if follow_up:
        try:
            datetime.strptime(follow_up, "%Y-%m-%d")
        except ValueError:
            return False, "Follow-up date is not valid.", None
    return True, "Prescription created.", {
        "patient_id": int(patient_id),
        "doctor": doctor,
        "diagnosis": diagnosis,
        "medicines": medicines,
        "advice": advice,
        "follow_up": follow_up,
    }


def page_header(title, subtitle, action_label=None, action_href=None):
    action = f'<a class="button primary" href="{action_href}">{action_label}</a>' if action_label and action_href else ""
    return f"""
    <header class="topbar">
      <div>
        <span class="eyebrow">MediCare Hub</span>
        <h1>{esc(title)}</h1>
        <p>{esc(subtitle)}</p>
      </div>
      {action}
    </header>
    """


def dashboard(user=None, message=None):
    conn = db()
    stats = {
        "patients": conn.execute("SELECT COUNT(*) FROM patients").fetchone()[0],
        "appointments": conn.execute("SELECT COUNT(*) FROM appointments").fetchone()[0],
        "video": conn.execute("SELECT COUNT(*) FROM appointments WHERE consultation_type='Video'").fetchone()[0],
        "prescriptions": conn.execute("SELECT COUNT(*) FROM prescriptions").fetchone()[0],
    }
    appointments = conn.execute(
        """
        SELECT appointments.*, patients.name
        FROM appointments JOIN patients ON patients.id = appointments.patient_id
        ORDER BY appointment_date, appointment_time LIMIT 5
        """
    ).fetchall()
    prescriptions = conn.execute(
        """
        SELECT prescriptions.*, patients.name
        FROM prescriptions JOIN patients ON patients.id = prescriptions.patient_id
        ORDER BY prescriptions.id DESC LIMIT 4
        """
    ).fetchall()
    conn.close()

    appointment_rows = "".join(
        f"""
        <tr>
          <td>{esc(a["appointment_date"])} {esc(a["appointment_time"])}</td>
          <td>{esc(a["name"])}</td>
          <td>{esc(a["doctor"])}</td>
          <td><span class="pill">{esc(a["consultation_type"])}</span></td>
          <td>{esc(a["status"])}</td>
        </tr>
        """
        for a in appointments
    )
    prescription_cards = "".join(
        f"""
        <article class="record">
          <strong>{esc(p["name"])}</strong>
          <span>{esc(p["diagnosis"])}</span>
          <small>{esc(p["doctor"])} | {esc(p["created_at"])}</small>
        </article>
        """
        for p in prescriptions
    )

    body = f"""
    {page_header("Clinic Dashboard", "Run patient intake, appointment booking, and prescriptions from one calm workspace.", "Add Patient", "/patients")}

    <section class="quick-actions">
      <a href="/patients"><b>New Patient</b><span>Register profile and notes</span></a>
      <a href="/appointments"><b>Book Visit</b><span>Chamber, video, or phone</span></a>
      <a href="/prescriptions"><b>Write Rx</b><span>Create treatment advice</span></a>
    </section>

    <section class="stats">
      <div><small>Patients</small><span>{stats["patients"]}</span></div>
      <div><small>Appointments</small><span>{stats["appointments"]}</span></div>
      <div><small>Video Consults</small><span>{stats["video"]}</span></div>
      <div><small>Prescriptions</small><span>{stats["prescriptions"]}</span></div>
    </section>

    <section class="grid two">
      <div class="panel">
        <div class="panel-title">
          <h2>Upcoming Appointments</h2>
          <a href="/appointments">Manage</a>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Date</th><th>Patient</th><th>Doctor</th><th>Mode</th><th>Status</th></tr></thead>
            <tbody>{appointment_rows or '<tr><td colspan="5" class="empty">No appointments yet.</td></tr>'}</tbody>
          </table>
        </div>
      </div>
      <div class="panel">
        <div class="panel-title">
          <h2>Recent Prescriptions</h2>
          <a href="/prescriptions">Create</a>
        </div>
        <div class="records">{prescription_cards or '<p class="empty-card">No prescriptions yet.</p>'}</div>
      </div>
    </section>
    """
    return layout("Dashboard", body, "/", user, message)


def patients_page(user=None, message=None):
    conn = db()
    patients = conn.execute("SELECT * FROM patients ORDER BY id DESC").fetchall()
    conn.close()
    patient_rows = "".join(
        f"""
        <tr>
          <td>{esc(p["name"])}</td>
          <td>{esc(p["phone"])}</td>
          <td>{esc(p["age"])}</td>
          <td>{esc(p["gender"])}</td>
          <td>{esc(p["blood_group"])}</td>
          <td>{esc(p["notes"])}</td>
        </tr>
        """
        for p in patients
    )
    body = f"""
    {page_header("Patients", "Register a patient first, then book visits or write prescriptions from the same record.", "Book Appointment", "/appointments")}
    <section class="grid form-grid">
      <form class="panel" method="post" action="/patients">
        <div class="form-head"><h2>Add Patient</h2><small>Basic identity and clinical notes</small></div>
        {field("Full name", "name")}
        {field("Phone", "phone", "tel")}
        {field("Age", "age", "number")}
        {field("Gender", "gender", options=["Male", "Female", "Other"])}
        {field("Blood group", "blood_group", required=False, options=["", "A+", "A-", "B+", "B-", "O+", "O-", "AB+", "AB-"])}
        {field("Medical notes", "notes", required=False, textarea=True)}
        <button class="button primary" type="submit">Save Patient</button>
      </form>
      <div class="panel">
        <div class="panel-title"><h2>Patient Records</h2><span>{len(patients)} total</span></div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Name</th><th>Phone</th><th>Age</th><th>Gender</th><th>Blood</th><th>Notes</th></tr></thead>
            <tbody>{patient_rows or '<tr><td colspan="6" class="empty">No patients yet.</td></tr>'}</tbody>
          </table>
        </div>
      </div>
    </section>
    """
    return layout("Patients", body, "/patients", user, message)


def appointments_page(user=None, message=None):
    conn = db()
    patients = conn.execute("SELECT id, name, phone FROM patients ORDER BY name").fetchall()
    appointments = conn.execute(
        """
        SELECT appointments.*, patients.name
        FROM appointments JOIN patients ON patients.id = appointments.patient_id
        ORDER BY appointment_date DESC, appointment_time DESC
        """
    ).fetchall()
    conn.close()
    appointment_rows = "".join(
        f"""
        <tr>
          <td>{esc(a["appointment_date"])} {esc(a["appointment_time"])}</td>
          <td>{esc(a["name"])}</td>
          <td>{esc(a["doctor"])}</td>
          <td><span class="pill">{esc(a["consultation_type"])}</span></td>
          <td>{esc(a["reason"])}</td>
          <td>{esc(a["status"])}</td>
        </tr>
        """
        for a in appointments
    )
    body = f"""
    {page_header("Appointments", "Create a clear schedule for chamber, video, and phone consultations.", "Write Prescription", "/prescriptions")}
    <section class="grid form-grid">
      <form class="panel" method="post" action="/appointments">
        <div class="form-head"><h2>Book Appointment</h2><small>Select patient, doctor, and consultation mode</small></div>
        <label><span>Patient</span><select name="patient_id" required>{rows_to_options(patients)}</select></label>
        {field("Doctor", "doctor")}
        {field("Date", "appointment_date", "date")}
        {field("Time", "appointment_time", "time")}
        {field("Consultation type", "consultation_type", options=["Chamber", "Video", "Phone"])}
        {field("Reason", "reason", required=False, textarea=True)}
        <button class="button primary" type="submit">Book</button>
      </form>
      <div class="panel">
        <div class="panel-title"><h2>Schedule</h2><span>{len(appointments)} booked</span></div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Date</th><th>Patient</th><th>Doctor</th><th>Mode</th><th>Reason</th><th>Status</th></tr></thead>
            <tbody>{appointment_rows or '<tr><td colspan="6" class="empty">No appointments yet.</td></tr>'}</tbody>
          </table>
        </div>
      </div>
    </section>
    """
    return layout("Appointments", body, "/appointments", user, message)


def prescriptions_page(user=None, message=None):
    conn = db()
    patients = conn.execute("SELECT id, name, phone FROM patients ORDER BY name").fetchall()
    prescriptions = conn.execute(
        """
        SELECT prescriptions.*, patients.name, patients.age, patients.gender
        FROM prescriptions JOIN patients ON patients.id = prescriptions.patient_id
        ORDER BY prescriptions.id DESC
        """
    ).fetchall()
    conn.close()
    prescription_cards = "".join(
        f"""
        <article class="prescription">
          <div>
            <h3>{esc(p["name"])}</h3>
            <small>{esc(p["age"])} yrs | {esc(p["gender"])} | {esc(p["created_at"])}</small>
          </div>
          <p><b>Doctor:</b> {esc(p["doctor"])}</p>
          <p><b>Diagnosis:</b> {esc(p["diagnosis"])}</p>
          <pre>{esc(p["medicines"])}</pre>
          <p><b>Advice:</b> {esc(p["advice"])}</p>
          <p><b>Follow-up:</b> {esc(p["follow_up"])}</p>
        </article>
        """
        for p in prescriptions
    )
    body = f"""
    {page_header("E-Prescriptions", "Write diagnosis, medicines, advice, and follow-up in a printable format.", "Add Patient", "/patients")}
    <section class="grid form-grid">
      <form class="panel" method="post" action="/prescriptions">
        <div class="form-head"><h2>New Prescription</h2><small>Clinical summary and medicine plan</small></div>
        <label><span>Patient</span><select name="patient_id" required>{rows_to_options(patients)}</select></label>
        {field("Doctor", "doctor")}
        {field("Diagnosis", "diagnosis")}
        {field("Medicines", "medicines", textarea=True)}
        {field("Advice", "advice", required=False, textarea=True)}
        {field("Follow-up date", "follow_up", "date", required=False)}
        <button class="button primary" type="submit">Create</button>
      </form>
      <div class="panel">
        <div class="panel-title"><h2>Prescription History</h2><span>{len(prescriptions)} saved</span></div>
        <div class="prescription-list">{prescription_cards or '<p class="empty-card">No prescriptions yet.</p>'}</div>
      </div>
    </section>
    """
    return layout("Prescriptions", body, "/prescriptions", user, message)


def save_patient(data):
    execute_write(
        """
        INSERT INTO patients (name, phone, age, gender, blood_group, notes, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            data["name"],
            data["phone"],
            data["age"],
            data["gender"],
            data["blood_group"],
            data["notes"],
            datetime.now().strftime("%Y-%m-%d %H:%M"),
        ),
    )


def save_appointment(data):
    execute_write(
        """
        INSERT INTO appointments
        (patient_id, doctor, appointment_date, appointment_time, consultation_type, status, reason)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            data["patient_id"],
            data["doctor"],
            data["appointment_date"],
            data["appointment_time"],
            data["consultation_type"],
            "Booked",
            data["reason"],
        ),
    )


def save_prescription(data):
    execute_write(
        """
        INSERT INTO prescriptions
        (patient_id, doctor, diagnosis, medicines, advice, follow_up, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            data["patient_id"],
            data["doctor"],
            data["diagnosis"],
            data["medicines"],
            data["advice"],
            data["follow_up"],
            datetime.now().strftime("%Y-%m-%d %H:%M"),
        ),
    )


STYLE = """
:root {
  --bg: #f3f6f7;
  --panel: #ffffff;
  --panel-soft: #f8fbfb;
  --ink: #142024;
  --muted: #64727b;
  --line: #d8e1e5;
  --primary: #0d9488;
  --primary-dark: #0f5f59;
  --accent: #ca8a04;
  --danger: #b42318;
  --soft: #e7f7f5;
  --shadow: 0 18px 42px rgba(20, 32, 36, 0.08);
}
* { box-sizing: border-box; }
body {
  margin: 0;
  min-height: 100vh;
  display: grid;
  grid-template-columns: 264px minmax(0, 1fr);
  background: var(--bg);
  color: var(--ink);
  font-family: Inter, Arial, Helvetica, sans-serif;
}
.auth-page {
  display: grid;
  grid-template-columns: 1fr;
  place-items: center;
  padding: 24px;
  background: #edf4f3;
}
.auth-shell {
  width: min(430px, 100%);
}
.auth-card {
  display: grid;
  gap: 16px;
  padding: 24px;
  background: var(--panel);
  border: 1px solid var(--line);
  border-radius: 8px;
  box-shadow: var(--shadow);
}
.auth-brand {
  margin-bottom: 4px;
  color: var(--ink);
}
.login-hint {
  margin: 0;
  text-align: center;
  font-size: 13px;
}
.sidebar {
  min-height: 100vh;
  padding: 24px 18px;
  background: #132321;
  color: #fff;
  position: sticky;
  top: 0;
}
.brand {
  display: flex;
  gap: 12px;
  align-items: center;
  margin-bottom: 32px;
}
.brand-mark {
  width: 38px;
  height: 38px;
  display: grid;
  place-items: center;
  border-radius: 8px;
  background: var(--primary);
  font-size: 26px;
  font-weight: 700;
  box-shadow: 0 10px 30px rgba(13, 148, 136, 0.25);
}
.brand strong, .brand small { display: block; }
.brand small { color: #b8c7c4; margin-top: 2px; }
nav { display: grid; gap: 8px; }
nav a {
  display: flex;
  align-items: center;
  min-height: 44px;
  color: #e8f5f3;
  text-decoration: none;
  padding: 0 12px;
  border-radius: 8px;
  font-weight: 700;
  transition: background 150ms ease, color 150ms ease;
}
nav a:hover, nav a.active { background: rgba(255,255,255,0.1); color: #fff; }
nav a.active { box-shadow: inset 3px 0 0 var(--primary); }
.user-box {
  display: grid;
  gap: 10px;
  margin-top: 26px;
  padding: 12px;
  border: 1px solid rgba(255,255,255,0.12);
  border-radius: 8px;
  background: rgba(255,255,255,0.06);
}
.user-box b, .user-box small { display: block; }
.user-box small { color: #b8c7c4; margin-top: 2px; }
.user-box button {
  width: 100%;
  min-height: 34px;
  border: 0;
  border-radius: 8px;
  background: rgba(255,255,255,0.12);
  color: #fff;
  font-weight: 700;
  cursor: pointer;
}
.shell {
  width: min(1400px, 100%);
  padding: 32px;
  overflow-x: hidden;
}
.alert {
  margin-bottom: 16px;
  padding: 12px 14px;
  border-radius: 8px;
  border: 1px solid var(--line);
  background: var(--panel);
  font-weight: 700;
}
.alert.success {
  border-color: rgba(13, 148, 136, 0.35);
  color: var(--primary-dark);
  background: var(--soft);
}
.alert.error {
  border-color: rgba(180, 35, 24, 0.28);
  color: var(--danger);
  background: #fff1f0;
}
.topbar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 16px;
  margin-bottom: 18px;
}
h1, h2, h3, p { margin-top: 0; }
h1 {
  font-size: 34px;
  line-height: 1.1;
  margin-bottom: 8px;
  letter-spacing: 0;
}
h2 { font-size: 18px; margin-bottom: 0; }
h3 { margin-bottom: 5px; }
p, small { color: var(--muted); }
.eyebrow {
  display: inline-block;
  margin-bottom: 8px;
  color: var(--primary-dark);
  font-size: 12px;
  font-weight: 800;
  letter-spacing: 0;
  text-transform: uppercase;
}
.button {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-height: 42px;
  padding: 0 16px;
  border: 0;
  border-radius: 8px;
  text-decoration: none;
  font-weight: 700;
  cursor: pointer;
  transition: transform 140ms ease, background 140ms ease, box-shadow 140ms ease;
}
.primary { background: var(--primary-dark); color: #fff; box-shadow: 0 10px 24px rgba(15, 95, 89, 0.16); }
.primary:hover { background: #0a4d49; transform: translateY(-1px); }
.quick-actions {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 14px;
  margin-bottom: 18px;
}
.quick-actions a {
  display: grid;
  gap: 5px;
  min-height: 82px;
  padding: 16px;
  color: var(--ink);
  text-decoration: none;
  background: var(--panel);
  border: 1px solid var(--line);
  border-radius: 8px;
  box-shadow: 0 8px 26px rgba(20, 32, 36, 0.05);
}
.quick-actions a:hover {
  border-color: rgba(13, 148, 136, 0.45);
  box-shadow: var(--shadow);
}
.quick-actions span { color: var(--muted); font-size: 13px; }
.stats {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 14px;
  margin-bottom: 18px;
}
.stats div, .panel {
  background: var(--panel);
  border: 1px solid var(--line);
  border-radius: 8px;
}
.stats div {
  padding: 18px;
  box-shadow: 0 8px 26px rgba(20, 32, 36, 0.05);
}
.stats span {
  display: block;
  font-size: 30px;
  font-weight: 800;
  color: var(--primary-dark);
  margin-top: 4px;
}
.grid { display: grid; gap: 18px; }
.two { grid-template-columns: minmax(0, 1.45fr) minmax(320px, 0.8fr); }
.form-grid { grid-template-columns: minmax(310px, 380px) minmax(0, 1fr); align-items: start; }
.panel {
  padding: 18px;
  min-width: 0;
  box-shadow: var(--shadow);
}
.panel-title {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
  margin-bottom: 12px;
}
.panel-title a { color: var(--primary-dark); font-weight: 700; }
.panel-title span {
  color: var(--muted);
  font-size: 13px;
  font-weight: 700;
}
.form-head {
  display: grid;
  gap: 5px;
  padding-bottom: 12px;
  border-bottom: 1px solid var(--line);
  margin-bottom: 2px;
}
.table-wrap {
  width: 100%;
  overflow-x: auto;
  border: 1px solid var(--line);
  border-radius: 8px;
}
table {
  width: 100%;
  border-collapse: collapse;
  font-size: 14px;
  background: #fff;
}
th, td {
  padding: 12px 10px;
  border-bottom: 1px solid var(--line);
  text-align: left;
  vertical-align: top;
}
tr:last-child td { border-bottom: 0; }
th {
  color: var(--muted);
  font-size: 12px;
  text-transform: uppercase;
  background: var(--panel-soft);
  white-space: nowrap;
}
.pill {
  display: inline-block;
  padding: 5px 9px;
  border-radius: 999px;
  background: var(--soft);
  color: var(--primary-dark);
  font-size: 12px;
  font-weight: 700;
}
form { display: grid; gap: 13px; }
label { display: grid; gap: 6px; color: var(--muted); font-size: 13px; font-weight: 800; }
input, select, textarea {
  width: 100%;
  border: 1px solid var(--line);
  border-radius: 8px;
  padding: 11px 12px;
  font: inherit;
  color: var(--ink);
  background: #fff;
  outline: none;
  transition: border-color 140ms ease, box-shadow 140ms ease;
}
input:focus, select:focus, textarea:focus {
  border-color: var(--primary);
  box-shadow: 0 0 0 4px rgba(13, 148, 136, 0.12);
}
textarea { resize: vertical; }
.records, .prescription-list { display: grid; gap: 12px; }
.record {
  display: grid;
  gap: 5px;
  padding: 13px;
  border: 1px solid var(--line);
  border-radius: 8px;
  background: #fbfcfc;
}
.record span { color: var(--ink); }
.prescription {
  padding: 16px;
  border: 1px solid var(--line);
  border-radius: 8px;
  background: #fbfcfc;
}
.prescription p { margin-bottom: 8px; }
.prescription pre {
  white-space: pre-wrap;
  background: #f0f4f3;
  border-left: 4px solid var(--accent);
  padding: 12px;
  border-radius: 6px;
  color: var(--ink);
  font-family: Consolas, "Courier New", monospace;
  line-height: 1.45;
}
.empty, .empty-card {
  color: var(--muted);
  text-align: center;
}
.empty-card {
  padding: 22px;
  border: 1px dashed var(--line);
  border-radius: 8px;
  background: var(--panel-soft);
}
@media (max-width: 900px) {
  body { grid-template-columns: 1fr; }
  .sidebar {
    min-height: auto;
    position: static;
    padding: 18px;
  }
  nav { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .topbar { align-items: flex-start; flex-direction: column; }
  .quick-actions, .stats, .two, .form-grid { grid-template-columns: 1fr; }
  .shell { padding: 18px; }
  h1 { font-size: 28px; }
}
@media (max-width: 520px) {
  nav { grid-template-columns: 1fr; }
  .brand { margin-bottom: 18px; }
  .panel, .stats div, .quick-actions a { padding: 14px; }
}
"""


class App(BaseHTTPRequestHandler):
    def cookies(self):
        raw = self.headers.get("Cookie", "")
        items = {}
        for part in raw.split(";"):
            if "=" in part:
                key, value = part.strip().split("=", 1)
                items[key] = value
        return items

    def current_user(self):
        return verify_auth_cookie(self.cookies().get(AUTH_COOKIE))

    def query_message(self, parsed):
        params = parse_qs(parsed.query)
        if "ok" in params:
            return ("success", params["ok"][0])
        if "error" in params:
            return ("error", params["error"][0])
        return None

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/static/style.css":
            self.send(200, STYLE, "text/css")
        elif path == "/login":
            self.send(200, login_page(self.query_message(parsed)))
        elif not self.current_user():
            self.redirect("/login?error=" + quote("Please login first."))
        elif path == "/":
            self.send(200, dashboard(self.current_user(), self.query_message(parsed)))
        elif path == "/patients":
            self.send(200, patients_page(self.current_user(), self.query_message(parsed)))
        elif path == "/appointments":
            self.send(200, appointments_page(self.current_user(), self.query_message(parsed)))
        elif path == "/prescriptions":
            self.send(200, prescriptions_page(self.current_user(), self.query_message(parsed)))
        else:
            self.send(404, layout("Not Found", "<h1>Page not found</h1>", user=self.current_user()))

    def do_POST(self):
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode("utf-8"))
        if path == "/login":
            user = authenticate(required_value(form, "username"), required_value(form, "password"))
            if not user:
                self.redirect("/login?error=" + quote("Invalid username or password."))
                return
            self.send_response(303)
            self.send_header("Location", "/?ok=" + quote("Logged in successfully."))
            self.send_header("Set-Cookie", f"{AUTH_COOKIE}={quote(make_auth_cookie(user))}; HttpOnly; SameSite=Lax; Path=/")
            self.end_headers()
        elif path == "/logout":
            self.send_response(303)
            self.send_header("Location", "/login?ok=" + quote("Logged out."))
            self.send_header("Set-Cookie", f"{AUTH_COOKIE}=; Max-Age=0; HttpOnly; SameSite=Lax; Path=/")
            self.end_headers()
        elif not self.current_user():
            self.redirect("/login?error=" + quote("Please login first."))
        elif path == "/patients":
            ok, message, data = validate_patient(form)
            if not ok:
                self.redirect("/patients?error=" + quote(message))
                return
            save_patient(data)
            self.redirect("/patients?ok=" + quote(message))
        elif path == "/appointments":
            ok, message, data = validate_appointment(form)
            if not ok:
                self.redirect("/appointments?error=" + quote(message))
                return
            save_appointment(data)
            self.redirect("/appointments?ok=" + quote(message))
        elif path == "/prescriptions":
            ok, message, data = validate_prescription(form)
            if not ok:
                self.redirect("/prescriptions?error=" + quote(message))
                return
            save_prescription(data)
            self.redirect("/prescriptions?ok=" + quote(message))
        else:
            self.send(404, layout("Not Found", "<h1>Page not found</h1>", user=self.current_user()))

    def send(self, status, content, content_type="text/html; charset=utf-8"):
        data = content.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def redirect(self, location):
        self.send_response(303)
        self.send_header("Location", location)
        self.end_headers()

    def log_message(self, format, *args):
        return


if __name__ == "__main__":
    init_db()
    port = 8000
    server = ThreadingHTTPServer(("127.0.0.1", port), App)
    print(f"MediCare Hub running at http://127.0.0.1:{port}")
    server.serve_forever()
