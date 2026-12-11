from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify, send_file
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
import re
import os
import secrets
from io import BytesIO
from datetime import datetime, date, timedelta
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable, Image

app = Flask(__name__)

# Persistent secret key: reads from env var, then local file, then generates one
_key_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), '.secret_key')
if 'SECRET_KEY' in os.environ:
    app.secret_key = os.environ['SECRET_KEY']
elif os.path.exists(_key_file):
    with open(_key_file) as _f:
        app.secret_key = _f.read().strip()
else:
    app.secret_key = secrets.token_hex(32)
    with open(_key_file, 'w') as _f:
        _f.write(app.secret_key)

# Session cookie security
app.config['SESSION_COOKIE_HTTPONLY'] = True   # JS cannot access the session cookie
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'  # Blocks cross-site request forgery
# Set SESSION_COOKIE_SECURE = True in production once served over HTTPS

@app.after_request
def set_security_headers(response):
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    return response

USER_DB = 'users.db'



# Predefined list of chronic conditions
CHRONIC_CONDITIONS = [
    "Addison's Disease",
    "ALS (Amyotrophic Lateral Sclerosis)",
    "Alzheimer's Disease",
    "Anemia (Chronic)",
    "Ankylosing Spondylitis",
    "Arthritis",
    "Asthma",
    "Atrial Fibrillation",
    "Bipolar Disorder",
    "Bronchiectasis",
    "Celiac Disease",
    "Cerebral Palsy",
    "Chronic Fatigue Syndrome",
    "Chronic Kidney Disease",
    "Chronic Migraine",
    "Chronic Pain Syndrome",
    "Chronic Pancreatitis",
    "Chronic Sinusitis",
    "Chronic Urticaria",
    "Cirrhosis",
    "Complex Regional Pain Syndrome",
    "Congestive Heart Failure",
    "COPD",
    "Coronary Artery Disease",
    "Crohn's Disease",
    "Cushing's Syndrome",
    "Cystic Fibrosis",
    "Dementia",
    "Depression (Major Depressive Disorder)",
    "Diabetes Type 1",
    "Diabetes Type 2",
    "Diverticulitis",
    "Eczema",
    "Ehlers-Danlos Syndrome",
    "Endometriosis",
    "Epilepsy",
    "Fibromyalgia",
    "Functional Neurological Disorder",
    "Generalized Anxiety Disorder",
    "GERD",
    "Glaucoma",
    "Gout",
    "Graves' Disease",
    "Hashimoto's Thyroiditis",
    "Heart Disease",
    "Hemophilia",
    "Hepatitis B",
    "Hepatitis C",
    "Hidradenitis Suppurativa",
    "HIV/AIDS",
    "Huntington's Disease",
    "Hypertension",
    "Hyperthyroidism",
    "Hypothyroidism",
    "Inflammatory Bowel Disease",
    "Interstitial Cystitis",
    "Irritable Bowel Syndrome",
    "Long COVID / Post-COVID Syndrome",
    "Lupus",
    "Lyme Disease (Chronic)",
    "Macular Degeneration",
    "Marfan Syndrome",
    "Ménière's Disease",
    "Metabolic Syndrome",
    "Migraines",
    "Multiple Sclerosis",
    "Muscular Dystrophy",
    "Myasthenia Gravis",
    "Narcolepsy",
    "Obsessive-Compulsive Disorder (OCD)",
    "Osteoarthritis",
    "Osteoporosis",
    "Parkinson's Disease",
    "PCOS",
    "Peripheral Artery Disease",
    "Peripheral Neuropathy",
    "Polycystic Kidney Disease",
    "Polymyalgia Rheumatica",
    "Post-Traumatic Stress Disorder (PTSD)",
    "Psoriasis",
    "Psoriatic Arthritis",
    "Pulmonary Fibrosis",
    "Pulmonary Hypertension",
    "Raynaud's Disease",
    "Restless Legs Syndrome",
    "Rheumatoid Arthritis",
    "Schizophrenia",
    "Scleroderma",
    "Sickle Cell Disease",
    "Sjögren's Syndrome",
    "Sleep Apnea",
    "Thalassemia",
    "Trigeminal Neuralgia",
    "Ulcerative Colitis",
    "Vasculitis",
    "Vitiligo"
]



# Initialize the database
def init_databases():
    conn = sqlite3.connect(USER_DB)
    cursor = conn.cursor()

    # Users table
    cursor.execute('''CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        first_name TEXT NOT NULL,
        last_name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL
    )''')

    # Migrate: rename illnesses table to conditions if it exists
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='illnesses'")
    if cursor.fetchone():
        cursor.execute('ALTER TABLE illnesses RENAME TO conditions')
        cursor.execute('ALTER TABLE conditions RENAME COLUMN illness_name TO condition_name')

    # Conditions table
    cursor.execute('''CREATE TABLE IF NOT EXISTS conditions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        condition_name TEXT NOT NULL,
        triggers TEXT NULL,
        important_information TEXT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id)
    )''')

    # Migrate: add important_information column if it doesn't exist
    try:
        cursor.execute('ALTER TABLE conditions ADD COLUMN important_information TEXT NULL')
    except sqlite3.OperationalError:
        pass

    # Migrate: add optional date_of_birth column (stored as YYYY-MM-DD)
    try:
        cursor.execute('ALTER TABLE users ADD COLUMN date_of_birth TEXT NULL')
    except sqlite3.OperationalError:
        pass

    # Migrate: add email verification columns
    for col in [
        'ALTER TABLE users ADD COLUMN is_verified INTEGER DEFAULT 0',
        'ALTER TABLE users ADD COLUMN verification_token TEXT',
        'ALTER TABLE users ADD COLUMN token_expires_at TIMESTAMP',
    ]:
        try:
            cursor.execute(col)
        except sqlite3.OperationalError:
            pass
    # Mark existing accounts (created before this feature) as already verified
    cursor.execute("UPDATE users SET is_verified = 1 WHERE verification_token IS NULL AND is_verified = 0")


    # Flare Ups table
    cursor.execute('''CREATE TABLE IF NOT EXISTS flare_ups (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        begin_time DATETIME NOT NULL,
        end_time DATETIME NOT NULL,
        flareup_comment TEXT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id)
    )''')

    # Junction table linking flare ups to conditions
    cursor.execute('''CREATE TABLE IF NOT EXISTS flare_up_conditions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        flare_up_id INTEGER NOT NULL,
        condition_id INTEGER NOT NULL,
        FOREIGN KEY (flare_up_id) REFERENCES flare_ups(id),
        FOREIGN KEY (condition_id) REFERENCES conditions(id)
    )''')

    # Daily check-ins: one row per user per day
    cursor.execute('''CREATE TABLE IF NOT EXISTS checkins (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        checkin_date TEXT NOT NULL,
        pain INTEGER NULL,
        energy INTEGER NULL,
        mood INTEGER NULL,
        sleep_hours TEXT NULL,
        sleep_quality INTEGER NULL,
        exercise TEXT NULL,
        notes TEXT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE (user_id, checkin_date),
        FOREIGN KEY (user_id) REFERENCES users(id)
    )''')

    # Whether each regular medication was taken on a check-in day
    cursor.execute('''CREATE TABLE IF NOT EXISTS checkin_medications (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        checkin_id INTEGER NOT NULL,
        medication_id INTEGER NOT NULL,
        status TEXT NOT NULL,
        UNIQUE (checkin_id, medication_id),
        FOREIGN KEY (checkin_id) REFERENCES checkins(id),
        FOREIGN KEY (medication_id) REFERENCES medications(id)
    )''')

    # Junction table linking flare ups to medications taken for them
    cursor.execute('''CREATE TABLE IF NOT EXISTS flare_up_medications (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        flare_up_id INTEGER NOT NULL,
        medication_id INTEGER NOT NULL,
        FOREIGN KEY (flare_up_id) REFERENCES flare_ups(id),
        FOREIGN KEY (medication_id) REFERENCES medications(id)
    )''')

    # Medications table
    cursor.execute('''CREATE TABLE IF NOT EXISTS medications (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        name TEXT NOT NULL,
        dose TEXT NULL,
        frequency TEXT NULL,
        condition_id INTEGER NULL,
        notes TEXT NULL,
        is_active INTEGER NOT NULL DEFAULT 1,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id),
        FOREIGN KEY (condition_id) REFERENCES conditions(id)
    )''')

    # Contact page content table
    cursor.execute('''CREATE TABLE IF NOT EXISTS contact_content (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )''')
    defaults = [
        ('contact_email', 'spoonie.chronic.manager@gmail.com'),
        ('about_name', 'Jackson Keen'),
        ('about_intro', 'I am a solo developer trying to use my programming abilities for good and make a difference.'),
        ('about_mission', 'I have been inspired to focus heavily on developing a chronic condition manager due to the lack of free services available for those with chronic conditions. This has been brought to my attention through the struggles faced by those closest to me and their limited support from software online.')
    ]
    for key, value in defaults:
        cursor.execute('INSERT OR IGNORE INTO contact_content (key, value) VALUES (?, ?)', (key, value))

    conn.commit()
    conn.close()
init_databases()





# Helper functions for database connections
def get_user_conn():
    return sqlite3.connect(USER_DB)


#_______________________ checks if the users personal information is valid _______________________
def is_valid_email(email):
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return isinstance(email, str) and re.match(pattern, email)

def parse_date_of_birth(value):
    """Return the date of birth as 'YYYY-MM-DD', or None if it isn't a valid past date."""
    try:
        dob = date.fromisoformat((value or '').strip())
    except ValueError:
        return None
    if dob > date.today() or dob.year < 1900:
        return None
    return dob.isoformat()

def get_password_error(password):
    if not isinstance(password, str):
        return 'Invalid password.'
    if len(password) < 8:
        return 'Password must be at least 8 characters long.'
    if len(password) > 64:
        return 'Password must be no more than 64 characters long.'
    if not re.search(r'[A-Z]', password):
        return 'Password must contain at least one uppercase letter.'
    if not re.search(r'[a-z]', password):
        return 'Password must contain at least one lowercase letter.'
    if not re.search(r'[0-9]', password):
        return 'Password must contain at least one number.'
    if not re.search(r'[!@#$%^&*()\-_=+\[\]{};:\'",.<>?/\\|`~]', password):
        return 'Password must contain at least one special character (e.g. !@#$%).'
    return None

def is_valid_name(name):
    return isinstance(name, str) and len(name.strip()) >= 1
#_______________________ end valid personal information _______________________




#_______________________ index page _______________________
@app.route('/')
def index():
    first_name = session.get('first_name')
    return render_template('index.html', first_name=first_name)
#_______________________ end index page _______________________




# _____________________ Log page _______________________
def get_flare_up_medications(cursor, flare_up_ids):
    """Return {flare_up_id: [(medication_id, name), ...]} for this user's flare ups."""
    meds_map = {}
    if flare_up_ids:
        placeholders = ','.join('?' * len(flare_up_ids))
        cursor.execute(f'''
            SELECT fum.flare_up_id, m.id, m.name
            FROM flare_up_medications fum
            JOIN medications m ON m.id = fum.medication_id
            WHERE fum.flare_up_id IN ({placeholders}) AND m.user_id = ?
            ORDER BY m.name COLLATE NOCASE
        ''', [*flare_up_ids, session['user_id']])
        for fup_id, mid, mname in cursor.fetchall():
            meds_map.setdefault(fup_id, []).append((mid, mname))
    return meds_map


def save_flare_up_conditions(cursor, flare_up_id, condition_ids):
    """Replace the conditions linked to a flare up, only allowing this user's own conditions."""
    cursor.execute('DELETE FROM flare_up_conditions WHERE flare_up_id = ?', (flare_up_id,))
    for condition_id in set(condition_ids):
        cursor.execute('SELECT id FROM conditions WHERE id = ? AND user_id = ?', (condition_id, session['user_id']))
        row = cursor.fetchone()
        if row:
            cursor.execute(
                'INSERT INTO flare_up_conditions (flare_up_id, condition_id) VALUES (?, ?)',
                (flare_up_id, row[0])
            )


def save_flare_up_medications(cursor, flare_up_id, medication_ids):
    """Replace the medications linked to a flare up, only allowing this user's own medications."""
    cursor.execute('DELETE FROM flare_up_medications WHERE flare_up_id = ?', (flare_up_id,))
    for med_id in set(medication_ids):
        cursor.execute('SELECT id FROM medications WHERE id = ? AND user_id = ?', (med_id, session['user_id']))
        row = cursor.fetchone()
        if row:
            cursor.execute(
                'INSERT INTO flare_up_medications (flare_up_id, medication_id) VALUES (?, ?)',
                (flare_up_id, row[0])
            )


@app.route('/log')
def log():
    user_logs = []
    user_conditions = []
    user_meds = []
    if session.get('user_id'):
        conn = get_user_conn()
        cursor = conn.cursor()

        # Fetch flare ups
        cursor.execute(
            'SELECT id, begin_time, end_time, flareup_comment FROM flare_ups WHERE user_id = ?',
            (session['user_id'],)
        )
        rows = cursor.fetchall()

        # Fetch which conditions are linked to each flare up
        flare_up_ids = [row[0] for row in rows]
        conditions_name_map = {}
        conditions_id_map = {}
        if flare_up_ids:
            placeholders = ','.join('?' * len(flare_up_ids))
            cursor.execute(f'''
                SELECT fuc.flare_up_id, fuc.condition_id, c.condition_name
                FROM flare_up_conditions fuc
                JOIN conditions c ON c.id = fuc.condition_id
                WHERE fuc.flare_up_id IN ({placeholders})
            ''', flare_up_ids)
            for fup_id, cid, cname in cursor.fetchall():
                conditions_name_map.setdefault(fup_id, []).append(cname)
                conditions_id_map.setdefault(fup_id, []).append(cid)

        meds_map = get_flare_up_medications(cursor, flare_up_ids)

        user_logs = [
            (row[0], row[1], row[2], row[3] or '',
             conditions_name_map.get(row[0], []), conditions_id_map.get(row[0], []),
             [name for _, name in meds_map.get(row[0], [])], [mid for mid, _ in meds_map.get(row[0], [])])
            for row in rows
        ]

        # Fetch user's conditions for the form
        cursor.execute(
            'SELECT id, condition_name FROM conditions WHERE user_id = ?',
            (session['user_id'],)
        )
        user_conditions = cursor.fetchall()

        # Fetch user's medications for the form
        cursor.execute(
            'SELECT id, name, dose, frequency, is_active FROM medications WHERE user_id = ? ORDER BY name COLLATE NOCASE',
            (session['user_id'],)
        )
        user_meds = [
            {'id': r[0], 'name': r[1], 'dose': r[2] or '', 'as_needed': r[3] == AS_NEEDED, 'is_active': bool(r[4])}
            for r in cursor.fetchall()
        ]
        conn.close()

    return render_template(
        'log.html',
        user_logs=user_logs,
        user_conditions=user_conditions,
        user_meds=user_meds,
        has_active_meds=any(m['is_active'] for m in user_meds),
    )

# handles the flare up logs into the database
@app.route('/log_flareups', methods=['POST'])
def log_flareups():
    if not session.get('user_id'):
        flash('Please sign in to log flare ups.', 'error')
        return redirect('/signup')

    begin_time = request.form.get('flare_up_begun')
    end_time = request.form.get('flare_up_end')
    comment = request.form.get('flareup_information', '')

    if not begin_time or not end_time:
        flash('Please provide both start and end times.', 'error')
        return redirect('/log')

    selected_condition_ids = request.form.getlist('condition_ids')

    conn = get_user_conn()
    cursor = conn.cursor()
    cursor.execute(
        'INSERT INTO flare_ups (user_id, begin_time, end_time, flareup_comment) VALUES (?, ?, ?, ?)',
        (session['user_id'], begin_time, end_time, comment)
    )
    flare_up_id = cursor.lastrowid

    save_flare_up_conditions(cursor, flare_up_id, selected_condition_ids)
    save_flare_up_medications(cursor, flare_up_id, request.form.getlist('medication_ids'))

    conn.commit()
    conn.close()

    flash('Flare up logged successfully!', 'success')
    return redirect('/log')
# _______________________ end log page _______________________




# _____________________ Check-In page _______________________
SLEEP_HOURS_OPTIONS = [
    'Less than 4 hours', '4-5 hours', '5-6 hours', '6-7 hours', '7-8 hours', '8-9 hours', '9+ hours',
]
EXERCISE_OPTIONS = ['None', 'Light', 'Moderate', 'Intense']
MOOD_LABELS = {1: 'Very low', 2: 'Low', 3: 'Okay', 4: 'Good', 5: 'Very good'}
SLEEP_QUALITY_LABELS = {1: 'Very poor', 2: 'Poor', 3: 'Okay', 4: 'Good', 5: 'Very good'}
MED_STATUS_LABELS = {'taken': 'Taken', 'partly': 'Partly taken', 'missed': 'Missed'}


def parse_checkin_date(value):
    """Return a date that is valid for a check-in (not in the future), or None."""
    try:
        d = date.fromisoformat((value or '').strip())
    except ValueError:
        return None
    if d > date.today() or d.year < 1900:
        return None
    return d


def int_in_range(value, low, high):
    """Return value as an int if it's within low..high, otherwise None (= not answered)."""
    try:
        n = int(value)
    except (TypeError, ValueError):
        return None
    return n if low <= n <= high else None


@app.route('/checkin', methods=['GET', 'POST'])
def checkin():
    if not session.get('user_id'):
        flash('Please sign in to do a check-in.', 'error')
        return redirect('/signin')

    user_id = session['user_id']
    conn = get_user_conn()
    cursor = conn.cursor()

    if request.method == 'POST':
        checkin_date = parse_checkin_date(request.form.get('checkin_date'))
        if not checkin_date:
            conn.close()
            flash('Please choose a valid date (today or earlier).', 'error')
            return redirect('/checkin')

        sleep_hours = request.form.get('sleep_hours', '')
        exercise = request.form.get('exercise', '')
        notes = request.form.get('notes', '').strip()[:2000]
        values = (
            int_in_range(request.form.get('pain'), 0, 10),
            int_in_range(request.form.get('energy'), 0, 10),
            int_in_range(request.form.get('mood'), 1, 5),
            sleep_hours if sleep_hours in SLEEP_HOURS_OPTIONS else None,
            int_in_range(request.form.get('sleep_quality'), 1, 5),
            exercise if exercise in EXERCISE_OPTIONS else None,
            notes or None,
        )

        # One check-in per day: update the day's row if it already exists
        cursor.execute(
            '''INSERT INTO checkins (user_id, checkin_date, pain, energy, mood, sleep_hours, sleep_quality, exercise, notes)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT (user_id, checkin_date) DO UPDATE SET
                   pain = excluded.pain, energy = excluded.energy, mood = excluded.mood,
                   sleep_hours = excluded.sleep_hours, sleep_quality = excluded.sleep_quality,
                   exercise = excluded.exercise, notes = excluded.notes,
                   updated_at = CURRENT_TIMESTAMP''',
            (user_id, checkin_date.isoformat(), *values)
        )
        cursor.execute(
            'SELECT id FROM checkins WHERE user_id = ? AND checkin_date = ?',
            (user_id, checkin_date.isoformat())
        )
        checkin_id = cursor.fetchone()[0]

        # Medications: form fields are named med_<id> with a value of taken / partly / missed
        cursor.execute('DELETE FROM checkin_medications WHERE checkin_id = ?', (checkin_id,))
        cursor.execute('SELECT id FROM medications WHERE user_id = ?', (user_id,))
        own_med_ids = {row[0] for row in cursor.fetchall()}
        for key, status in request.form.items():
            if not key.startswith('med_') or status not in MED_STATUS_LABELS:
                continue
            try:
                med_id = int(key[4:])
            except ValueError:
                continue
            if med_id in own_med_ids:
                cursor.execute(
                    'INSERT INTO checkin_medications (checkin_id, medication_id, status) VALUES (?, ?, ?)',
                    (checkin_id, med_id, status)
                )

        conn.commit()
        conn.close()
        flash(f"Check-in saved for {checkin_date.strftime('%d %B %Y')}.", 'success')
        return redirect(url_for('checkin', date=checkin_date.isoformat()))

    # GET: show the form for the chosen day (today by default), filled in if already done
    selected_date = parse_checkin_date(request.args.get('date')) or date.today()
    cursor.execute(
        '''SELECT id, pain, energy, mood, sleep_hours, sleep_quality, exercise, notes
           FROM checkins WHERE user_id = ? AND checkin_date = ?''',
        (user_id, selected_date.isoformat())
    )
    row = cursor.fetchone()
    existing = None
    med_statuses = {}
    if row:
        existing = {
            'pain': row[1], 'energy': row[2], 'mood': row[3], 'sleep_hours': row[4],
            'sleep_quality': row[5], 'exercise': row[6], 'notes': row[7] or '',
        }
        cursor.execute('SELECT medication_id, status FROM checkin_medications WHERE checkin_id = ?', (row[0],))
        med_statuses = dict(cursor.fetchall())

    # Regular (scheduled) current medications, plus any already recorded on this day
    cursor.execute(
        '''SELECT id, name, dose, frequency, is_active FROM medications
           WHERE user_id = ? ORDER BY name COLLATE NOCASE''',
        (user_id,)
    )
    regular_meds = [
        {'id': r[0], 'name': r[1], 'dose': r[2] or '', 'frequency': r[3] or '', 'is_active': bool(r[4])}
        for r in cursor.fetchall()
        if r[0] in med_statuses or (r[4] and r[3] != AS_NEEDED)
    ]

    # Recent check-ins for the history table
    cursor.execute(
        '''SELECT c.checkin_date, c.pain, c.energy, c.mood, c.sleep_hours, c.sleep_quality, c.exercise, c.notes,
                  SUM(CASE WHEN cm.status = 'missed' THEN 1 ELSE 0 END),
                  SUM(CASE WHEN cm.status = 'partly' THEN 1 ELSE 0 END),
                  COUNT(cm.id)
           FROM checkins c
           LEFT JOIN checkin_medications cm ON cm.checkin_id = c.id
           WHERE c.user_id = ?
           GROUP BY c.id
           ORDER BY c.checkin_date DESC
           LIMIT 14''',
        (user_id,)
    )
    recent = []
    for r in cursor.fetchall():
        if r[10]:
            parts = []
            if r[8]:
                parts.append(f'{r[8]} missed')
            if r[9]:
                parts.append(f'{r[9]} partly')
            meds_summary = ', '.join(parts) or 'All taken'
        else:
            meds_summary = ''
        recent.append({
            'date': r[0],
            'date_display': date.fromisoformat(r[0]).strftime('%a %d %b %Y'),
            'pain': r[1], 'energy': r[2],
            'mood': MOOD_LABELS.get(r[3], ''),
            'sleep_hours': r[4] or '',
            'sleep_quality': SLEEP_QUALITY_LABELS.get(r[5], ''),
            'exercise': r[6] or '', 'notes': r[7] or '',
            'meds_summary': meds_summary,
        })
    conn.close()

    return render_template(
        'checkin.html',
        selected_date=selected_date.isoformat(),
        selected_date_display=selected_date.strftime('%A %d %B %Y'),
        is_today=selected_date == date.today(),
        today=date.today().isoformat(),
        existing=existing,
        regular_meds=regular_meds,
        med_statuses=med_statuses,
        recent=recent,
        sleep_hours_options=SLEEP_HOURS_OPTIONS,
        exercise_options=EXERCISE_OPTIONS,
        mood_labels=MOOD_LABELS,
        sleep_quality_labels=SLEEP_QUALITY_LABELS,
        med_status_labels=MED_STATUS_LABELS,
    )
# _______________________End Check-In page _______________________



# _______________________ Summary page _______________________
@app.route('/summary')
def summary():
    if not session.get('user_id'):
        flash('Please sign in to view your summary.', 'error')
        return redirect('/signin')

    conn = get_user_conn()
    cursor = conn.cursor()

    # Get user info (excluding password)
    cursor.execute(
        'SELECT first_name, last_name, email FROM users WHERE id = ?',
        (session['user_id'],)
    )
    user = cursor.fetchone()
    user_info = {
        'first_name': user[0],
        'last_name': user[1],
        'email': user[2],
    }

    # Get user conditions
    cursor.execute(
        'SELECT condition_name, triggers, important_information, created_at FROM conditions WHERE user_id = ? ORDER BY created_at',
        (session['user_id'],)
    )
    conditions = cursor.fetchall()

    # Get user flare ups
    cursor.execute(
        'SELECT id, begin_time, end_time, flareup_comment, created_at FROM flare_ups WHERE user_id = ? ORDER BY begin_time DESC',
        (session['user_id'],)
    )
    flare_up_rows = cursor.fetchall()

    # Get linked conditions for each flare up
    flare_up_ids = [row[0] for row in flare_up_rows]
    conditions_map = {}
    if flare_up_ids:
        placeholders = ','.join('?' * len(flare_up_ids))
        cursor.execute(f'''
            SELECT fuc.flare_up_id, c.condition_name
            FROM flare_up_conditions fuc
            JOIN conditions c ON c.id = fuc.condition_id
            WHERE fuc.flare_up_id IN ({placeholders})
        ''', flare_up_ids)
        for fup_id, cname in cursor.fetchall():
            conditions_map.setdefault(fup_id, []).append(cname)

    meds_map = get_flare_up_medications(cursor, flare_up_ids)
    flare_ups = [
        (row[1], row[2], row[3], ', '.join(conditions_map.get(row[0], [])),
         ', '.join(name for _, name in meds_map.get(row[0], [])))
        for row in flare_up_rows
    ]
    conn.close()

    return render_template('summary.html', user_info=user_info, conditions=conditions, flare_ups=flare_ups)


PERIOD_PRESETS = {'7d': 7, '30d': 30, '3m': 91, '6m': 182, '1y': 365}


def resolve_period(args):
    """Work out the (start, end, error) date range for the summary PDF.
    start/end are None for 'all time'."""
    today = date.today()
    period = args.get('period', 'all')

    if period in PERIOD_PRESETS:
        return today - timedelta(days=PERIOD_PRESETS[period]), today, None
    if period == 'custom':
        try:
            start = date.fromisoformat(args.get('start', ''))
            end = date.fromisoformat(args.get('end', ''))
        except ValueError:
            return None, None, 'Please choose a valid start and end date.'
        if start > end:
            return None, None, 'The start date must be on or before the end date.'
        return start, end, None
    return None, None, None


@app.route('/download_summary')
def download_summary():
    if not session.get('user_id'):
        flash('Please sign in to download your summary.', 'error')
        return redirect('/signin')

    start, end, period_error = resolve_period(request.args)
    if period_error:
        flash(period_error, 'error')
        return redirect('/summary')

    conn = get_user_conn()
    cursor = conn.cursor()

    # Get user info (excluding password)
    cursor.execute(
        'SELECT first_name, last_name, email FROM users WHERE id = ?',
        (session['user_id'],)
    )
    user = cursor.fetchone()

    # Get user conditions
    cursor.execute(
        'SELECT condition_name, triggers, important_information, created_at FROM conditions WHERE user_id = ? ORDER BY created_at',
        (session['user_id'],)
    )
    conditions = cursor.fetchall()

    # Get user flare ups (within the chosen period) with linked conditions.
    # A flare up is included if it overlaps the period at all.
    flare_sql = 'SELECT id, begin_time, end_time, flareup_comment FROM flare_ups WHERE user_id = ?'
    flare_params = [session['user_id']]
    if start:
        flare_sql += ' AND end_time >= ? AND begin_time < ?'
        flare_params += [start.isoformat(), (end + timedelta(days=1)).isoformat()]
    flare_sql += ' ORDER BY begin_time DESC'
    cursor.execute(flare_sql, flare_params)
    flare_up_rows = cursor.fetchall()

    flare_up_ids = [row[0] for row in flare_up_rows]
    conditions_map = {}
    if flare_up_ids:
        placeholders = ','.join('?' * len(flare_up_ids))
        cursor.execute(f'''
            SELECT fuc.flare_up_id, c.condition_name
            FROM flare_up_conditions fuc
            JOIN conditions c ON c.id = fuc.condition_id
            WHERE fuc.flare_up_id IN ({placeholders})
        ''', flare_up_ids)
        for fup_id, cname in cursor.fetchall():
            conditions_map.setdefault(fup_id, []).append(cname)

    meds_map = get_flare_up_medications(cursor, flare_up_ids)
    flare_ups = [
        (row[1], row[2], row[3], ', '.join(conditions_map.get(row[0], [])),
         ', '.join(name for _, name in meds_map.get(row[0], [])))
        for row in flare_up_rows
    ]
    conn.close()

    period_names = {
        '7d': 'Last 7 days', '30d': 'Last 30 days', '3m': 'Last 3 months',
        '6m': 'Last 6 months', '1y': 'Last 12 months', 'custom': 'Custom range',
    }
    if start:
        period_name = period_names.get(request.args.get('period'), 'Custom range')
        if start == end:
            period_dates = start.strftime('%d %B %Y')
        else:
            period_dates = f"{start.strftime('%d %B %Y')} to {end.strftime('%d %B %Y')}"
    else:
        period_name = 'All time'
        period_dates = 'All recorded flare ups'

    # Create PDF in memory
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter, rightMargin=72, leftMargin=72, topMargin=72, bottomMargin=72)

    # Usable width: 8.5in - 1in left - 1in right = 6.5in
    usable_width = 6.5 * inch

    styles = getSampleStyleSheet()
    heading_style = ParagraphStyle(
        'CustomHeading',
        parent=styles['Heading2'],
        fontSize=14,
        spaceBefore=16,
        spaceAfter=8,
        textColor=colors.HexColor('#1b766c')
    )
    cell_style = ParagraphStyle('Cell', parent=styles['Normal'], fontSize=10, leading=13)
    header_cell_style = ParagraphStyle('HeaderCell', parent=styles['Normal'], fontSize=10,
                                       leading=13, textColor=colors.white, fontName='Helvetica-Bold')
    date_style = ParagraphStyle('Date', parent=styles['Normal'], fontSize=10, alignment=1)
    footer_style = ParagraphStyle('Footer', parent=styles['Normal'], fontSize=9, textColor=colors.gray, alignment=1)

    table_header_bg = colors.HexColor('#1b766c')
    table_row_bg = colors.HexColor('#f0faf8')
    table_alt_bg = colors.white
    table_grid = colors.HexColor('#2BB3A3')

    def make_table_style():
        return TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), table_header_bg),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [table_alt_bg, table_row_bg]),
            ('GRID', (0, 0), (-1, -1), 0.5, table_grid),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('TOPPADDING', (0, 0), (-1, -1), 7),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 7),
            ('LEFTPADDING', (0, 0), (-1, -1), 6),
            ('RIGHTPADDING', (0, 0), (-1, -1), 6),
        ])

    elements = []

    # Logo
    logo_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'static', 'images', 'spoonie_logo_black.png')
    if os.path.exists(logo_path):
        logo = Image(logo_path, width=2.2*inch, height=0.75*inch)
        logo.hAlign = 'CENTER'
        elements.append(logo)
        elements.append(Spacer(1, 8))

    elements.append(HRFlowable(width="100%", thickness=2, color=colors.HexColor('#1b766c')))
    elements.append(Spacer(1, 6))
    elements.append(Paragraph(f"Health Summary — Generated {datetime.now().strftime('%d %B %Y')}", date_style))
    elements.append(Spacer(1, 16))

    # Period Covered
    elements.append(Paragraph("Period Covered", heading_style))
    period_data = [
        [Paragraph('<b>Period</b>', cell_style), Paragraph(period_name, cell_style)],
        [Paragraph('<b>Dates</b>', cell_style), Paragraph(period_dates, cell_style)],
        [Paragraph('<b>Applies to</b>', cell_style),
         Paragraph('Flare Up Log (all conditions are always included)', cell_style)],
    ]
    period_table = Table(period_data, colWidths=[1.5*inch, usable_width - 1.5*inch])
    period_table.setStyle(TableStyle([
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('TOPPADDING', (0, 0), (-1, -1), 5),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
        ('LINEBELOW', (0, 0), (-1, -1), 0.5, colors.HexColor('#2BB3A3')),
    ]))
    elements.append(period_table)
    elements.append(Spacer(1, 16))

    # Personal Information
    elements.append(Paragraph("Personal Information", heading_style))
    user_data = [
        [Paragraph('<b>Name</b>', cell_style), Paragraph(f"{user[0]} {user[1]}", cell_style)],
        [Paragraph('<b>Email</b>', cell_style), Paragraph(user[2], cell_style)],
    ]
    user_table = Table(user_data, colWidths=[1.5*inch, usable_width - 1.5*inch])
    user_table.setStyle(TableStyle([
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('TOPPADDING', (0, 0), (-1, -1), 5),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
        ('LINEBELOW', (0, 0), (-1, -1), 0.5, colors.HexColor('#2BB3A3')),
    ]))
    elements.append(user_table)
    elements.append(Spacer(1, 16))

    # Conditions
    elements.append(Paragraph("My Conditions", heading_style))
    if conditions:
        col_w = [1.4*inch, 1.7*inch, 2.1*inch, 1.3*inch]
        conditions_data = [[
            Paragraph('Condition', header_cell_style),
            Paragraph('Triggers', header_cell_style),
            Paragraph('Important Information', header_cell_style),
            Paragraph('Added On', header_cell_style),
        ]]
        for c in conditions:
            conditions_data.append([
                Paragraph(c[0] or '-', cell_style),
                Paragraph(c[1] or '-', cell_style),
                Paragraph(c[2] or '-', cell_style),
                Paragraph(c[3][:10] if c[3] else '-', cell_style),
            ])
        conditions_table = Table(conditions_data, colWidths=col_w)
        conditions_table.setStyle(make_table_style())
        elements.append(conditions_table)
    else:
        elements.append(Paragraph("No conditions recorded yet.", cell_style))
    elements.append(Spacer(1, 16))

    # Flare Up Log
    elements.append(Paragraph(f"Flare Up Log — {period_name}", heading_style))
    if flare_ups:
        col_w = [1.25*inch, 1.25*inch, 1.15*inch, 1.15*inch, 1.7*inch]
        flareup_data = [[
            Paragraph('Conditions', header_cell_style),
            Paragraph('Medications Taken', header_cell_style),
            Paragraph('Start Time', header_cell_style),
            Paragraph('End Time', header_cell_style),
            Paragraph('Notes', header_cell_style),
        ]]
        for f in flare_ups:
            flareup_data.append([
                Paragraph(f[3] or '-', cell_style),
                Paragraph(f[4] or '-', cell_style),
                Paragraph(f[0].replace('T', ' ') if f[0] else '-', cell_style),
                Paragraph(f[1].replace('T', ' ') if f[1] else '-', cell_style),
                Paragraph(f[2] or '-', cell_style),
            ])
        flareup_table = Table(flareup_data, colWidths=col_w)
        flareup_table.setStyle(make_table_style())
        elements.append(flareup_table)
    else:
        msg = "No flare ups logged in this period." if start else "No flare ups logged yet."
        elements.append(Paragraph(msg, cell_style))

    # Footer
    elements.append(Spacer(1, 30))
    elements.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor('#2BB3A3')))
    elements.append(Spacer(1, 8))
    elements.append(Paragraph("Generated by Spoonie", footer_style))

    doc.build(elements)
    buffer.seek(0)

    if start:
        period_part = f"{start.strftime('%Y%m%d')}-{end.strftime('%Y%m%d')}"
    else:
        period_part = f"all_{datetime.now().strftime('%Y%m%d')}"
    filename = f"health_summary_{user[0]}_{user[1]}_{period_part}.pdf"
    return send_file(buffer, as_attachment=True, download_name=filename, mimetype='application/pdf')
# _______________________ End Summary Page _______________________


# _______________________ contact page _______________________
ADMIN_EMAIL = 'spoonie.chronic.manager@gmail.com'

@app.route('/contact')
def contact():
    conn = get_user_conn()
    cursor = conn.cursor()
    cursor.execute('SELECT key, value FROM contact_content')
    content = dict(cursor.fetchall())
    conn.close()
    is_admin = session.get('email') == ADMIN_EMAIL
    return render_template('contact.html', content=content, is_admin=is_admin)


@app.route('/update_contact', methods=['POST'])
def update_contact():
    if session.get('email') != ADMIN_EMAIL:
        flash('Unauthorised.', 'error')
        return redirect('/contact')

    conn = get_user_conn()
    cursor = conn.cursor()
    for key in ['contact_email', 'about_name', 'about_intro', 'about_mission']:
        value = request.form.get(key, '').strip()
        if value:
            cursor.execute('UPDATE contact_content SET value = ? WHERE key = ?', (value, key))
    conn.commit()
    conn.close()
    flash('Contact page updated.', 'success')
    return redirect('/contact')
# _______________________ end contact page _______________________



# _______________________ conditions page _______________________
@app.route('/conditions', methods=['GET', 'POST'])
def conditions():
    if request.method == 'POST':
        if not session.get('user_id'):
            flash('Please sign in to add conditions.', 'error')
            return redirect('/signup')

        selected_conditions = request.form.getlist('conditions')

        if selected_conditions:
            conn = get_user_conn()
            cursor = conn.cursor()

            for condition in selected_conditions:
                trigger_text = request.form.get(f'trigger_{condition}', '')
                important_info_text = request.form.get(f'important_info_{condition}', '')

                # Check if user already has this condition
                cursor.execute(
                    'SELECT id FROM conditions WHERE user_id = ? AND condition_name = ?',
                    (session['user_id'], condition)
                )
                if not cursor.fetchone():
                    cursor.execute(
                        'INSERT INTO conditions (user_id, condition_name, triggers, important_information) VALUES (?, ?, ?, ?)',
                        (session['user_id'], condition, trigger_text, important_info_text)
                    )

            conn.commit()
            conn.close()
            flash('Conditions added successfully!', 'success')

    # Get user's existing conditions
    user_conditions = []
    user_condition_names = []
    if session.get('user_id'):
        conn = get_user_conn()
        cursor = conn.cursor()
        cursor.execute(
            'SELECT id, condition_name, triggers, important_information FROM conditions WHERE user_id = ?',
            (session['user_id'],)
        )
        rows = cursor.fetchall()
        user_conditions = [(row[0], row[1], row[2] or '', row[3] or '') for row in rows]  # (id, name, triggers, important_info)
        user_condition_names = [row[1] for row in rows]
        conn.close()

    return render_template(
        'conditions.html',
        all_conditions=CHRONIC_CONDITIONS,
        user_conditions=user_conditions,
        user_condition_names=user_condition_names
    )


@app.route('/delete/<int:item_id>', methods=['POST'])
def delete_item(item_id):
    if not session.get('user_id'):
        flash('Please sign in to delete conditions.', 'error')
        return redirect('/signin')

    conn = get_user_conn()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM conditions WHERE id = ? AND user_id = ?", (item_id, session['user_id']))
    # Unlink any medications that were for this condition (keep the medications)
    cursor.execute(
        "UPDATE medications SET condition_id = NULL WHERE condition_id = ? AND user_id = ?",
        (item_id, session['user_id'])
    )
    conn.commit()
    conn.close()
    flash('Condition deleted.', 'success')
    return redirect(url_for('conditions'))


@app.route('/edit_condition/<int:item_id>', methods=['POST'])
def edit_condition(item_id):
    if not session.get('user_id'):
        return redirect('/signin')

    triggers = request.form.get('triggers', '')
    important_info = request.form.get('important_info', '')

    conn = get_user_conn()
    cursor = conn.cursor()
    cursor.execute(
        'UPDATE conditions SET triggers = ?, important_information = ? WHERE id = ? AND user_id = ?',
        (triggers, important_info, item_id, session['user_id'])
    )
    conn.commit()
    conn.close()
    flash('Condition updated.', 'success')
    return redirect('/conditions')


@app.route('/edit_flareup/<int:item_id>', methods=['POST'])
def edit_flareup(item_id):
    if not session.get('user_id'):
        return redirect('/signin')

    begin_time = request.form.get('flare_up_begun')
    end_time = request.form.get('flare_up_end')
    comment = request.form.get('flareup_information', '')
    selected_condition_ids = request.form.getlist('condition_ids')

    conn = get_user_conn()
    cursor = conn.cursor()

    # Make sure this flare up belongs to the signed-in user before changing anything
    cursor.execute('SELECT id FROM flare_ups WHERE id = ? AND user_id = ?', (item_id, session['user_id']))
    if not cursor.fetchone():
        conn.close()
        flash('Flare up not found.', 'error')
        return redirect('/log')

    cursor.execute(
        'UPDATE flare_ups SET begin_time = ?, end_time = ?, flareup_comment = ? WHERE id = ? AND user_id = ?',
        (begin_time, end_time, comment, item_id, session['user_id'])
    )
    save_flare_up_medications(cursor, item_id, request.form.getlist('medication_ids'))
    save_flare_up_conditions(cursor, item_id, selected_condition_ids)
    conn.commit()
    conn.close()
    flash('Flare up updated.', 'success')
    return redirect('/log')


@app.route('/delete_flareup/<int:item_id>', methods=['POST'])
def delete_flareup(item_id):
    if not session.get('user_id'):
        return redirect('/signin')

    conn = get_user_conn()
    cursor = conn.cursor()
    cursor.execute('SELECT id FROM flare_ups WHERE id = ? AND user_id = ?', (item_id, session['user_id']))
    if cursor.fetchone():
        cursor.execute('DELETE FROM flare_up_conditions WHERE flare_up_id = ?', (item_id,))
        cursor.execute('DELETE FROM flare_up_medications WHERE flare_up_id = ?', (item_id,))
    cursor.execute('DELETE FROM flare_ups WHERE id = ? AND user_id = ?', (item_id, session['user_id']))
    conn.commit()
    conn.close()
    flash('Flare up deleted.', 'success')
    return redirect('/log')
# _______________________ end conditions page _______________________


# _______________________ medications page _______________________
MEDICATION_FREQUENCIES = [
    'Once daily',
    'Twice daily',
    'Three times daily',
    'Four times daily',
    'Every other day',
    'Weekly',
    'Monthly',
    'As needed',
    'Other',
]
AS_NEEDED = 'As needed'


def read_medication_form(cursor):
    """Read and validate the medication form. Returns (values, error)."""
    name = request.form.get('name', '').strip()
    dose = request.form.get('dose', '').strip()
    frequency = request.form.get('frequency', '').strip()
    notes = request.form.get('notes', '').strip()
    condition_id = request.form.get('condition_id', '').strip()

    if not name:
        return None, 'Please enter the medication name.'
    if len(name) > 100 or len(dose) > 50 or len(notes) > 1000:
        return None, 'One of the fields is too long.'
    if frequency not in MEDICATION_FREQUENCIES:
        return None, 'Please choose how often you take it.'

    # Only allow linking to one of this user's own conditions
    if condition_id:
        cursor.execute(
            'SELECT id FROM conditions WHERE id = ? AND user_id = ?',
            (condition_id, session['user_id'])
        )
        row = cursor.fetchone()
        if not row:
            return None, 'Please choose one of your conditions.'
        condition_id = row[0]
    else:
        condition_id = None

    return {
        'name': name,
        'dose': dose or None,
        'frequency': frequency,
        'condition_id': condition_id,
        'notes': notes or None,
    }, None


@app.route('/medications', methods=['GET', 'POST'])
def medications():
    if not session.get('user_id'):
        flash('Please sign in to manage your medications.', 'error')
        return redirect('/signin')

    conn = get_user_conn()
    cursor = conn.cursor()

    if request.method == 'POST':
        values, error = read_medication_form(cursor)
        if error:
            flash(error, 'error')
        else:
            cursor.execute(
                '''INSERT INTO medications (user_id, name, dose, frequency, condition_id, notes)
                   VALUES (?, ?, ?, ?, ?, ?)''',
                (session['user_id'], values['name'], values['dose'], values['frequency'],
                 values['condition_id'], values['notes'])
            )
            conn.commit()
            flash(f"{values['name']} added.", 'success')
        conn.close()
        return redirect('/medications')

    cursor.execute(
        '''SELECT m.id, m.name, m.dose, m.frequency, m.condition_id, c.condition_name, m.notes, m.is_active
           FROM medications m
           LEFT JOIN conditions c ON c.id = m.condition_id AND c.user_id = m.user_id
           WHERE m.user_id = ?
           ORDER BY m.name COLLATE NOCASE''',
        (session['user_id'],)
    )
    meds = [
        {
            'id': r[0], 'name': r[1], 'dose': r[2] or '', 'frequency': r[3] or '',
            'condition_id': r[4], 'condition_name': r[5] or '', 'notes': r[6] or '',
            'is_active': bool(r[7]),
        }
        for r in cursor.fetchall()
    ]

    cursor.execute(
        'SELECT id, condition_name FROM conditions WHERE user_id = ? ORDER BY condition_name COLLATE NOCASE',
        (session['user_id'],)
    )
    user_conditions = cursor.fetchall()
    conn.close()

    # Current medications are grouped by how often they're taken:
    # "As needed" ones are flare-up / rescue medications, everything else is regular.
    active_meds = [m for m in meds if m['is_active']]
    return render_template(
        'medications.html',
        regular_meds=[m for m in active_meds if m['frequency'] != AS_NEEDED],
        as_needed_meds=[m for m in active_meds if m['frequency'] == AS_NEEDED],
        stopped_meds=[m for m in meds if not m['is_active']],
        user_conditions=user_conditions,
        frequencies=MEDICATION_FREQUENCIES,
    )


@app.route('/edit_medication/<int:med_id>', methods=['POST'])
def edit_medication(med_id):
    if not session.get('user_id'):
        return redirect('/signin')

    conn = get_user_conn()
    cursor = conn.cursor()
    values, error = read_medication_form(cursor)
    if error:
        conn.close()
        flash(error, 'error')
        return redirect('/medications')

    cursor.execute(
        '''UPDATE medications SET name = ?, dose = ?, frequency = ?, condition_id = ?, notes = ?
           WHERE id = ? AND user_id = ?''',
        (values['name'], values['dose'], values['frequency'], values['condition_id'],
         values['notes'], med_id, session['user_id'])
    )
    conn.commit()
    conn.close()
    flash('Medication updated.', 'success')
    return redirect('/medications')


@app.route('/toggle_medication/<int:med_id>', methods=['POST'])
def toggle_medication(med_id):
    if not session.get('user_id'):
        return redirect('/signin')

    conn = get_user_conn()
    cursor = conn.cursor()
    cursor.execute(
        'UPDATE medications SET is_active = 1 - is_active WHERE id = ? AND user_id = ?',
        (med_id, session['user_id'])
    )
    cursor.execute('SELECT is_active FROM medications WHERE id = ? AND user_id = ?', (med_id, session['user_id']))
    row = cursor.fetchone()
    conn.commit()
    conn.close()
    if row:
        flash('Medication moved back to current.' if row[0] else 'Medication marked as stopped.', 'success')
    return redirect('/medications')


@app.route('/delete_medication/<int:med_id>', methods=['POST'])
def delete_medication(med_id):
    if not session.get('user_id'):
        return redirect('/signin')

    conn = get_user_conn()
    cursor = conn.cursor()
    cursor.execute('SELECT id FROM medications WHERE id = ? AND user_id = ?', (med_id, session['user_id']))
    if cursor.fetchone():
        cursor.execute('DELETE FROM flare_up_medications WHERE medication_id = ?', (med_id,))
        cursor.execute('DELETE FROM checkin_medications WHERE medication_id = ?', (med_id,))
    cursor.execute('DELETE FROM medications WHERE id = ? AND user_id = ?', (med_id, session['user_id']))
    conn.commit()
    conn.close()
    flash('Medication deleted.', 'success')
    return redirect('/medications')
# _______________________ end medications page _______________________



# _______________________ sign in page _______________________
@app.route('/signin', methods=['GET', 'POST'])
def signin():
    if request.method == 'POST':
        email = request.form['email'].lower().strip()
        password = request.form['password']

        conn = get_user_conn()
        cursor = conn.cursor()
        cursor.execute(
            'SELECT id, first_name, last_name, email, password FROM users WHERE email = ?',
            (email,)
        )
        user = cursor.fetchone()
        conn.close()

        if user and check_password_hash(user[4], password):
            session['user_id'] = user[0]
            session['first_name'] = user[1]
            session['email'] = user[3]
            flash('Signin successful!', 'success')
            return redirect('/')
        flash('Invalid email or password!', 'error')
    return render_template('signin.html')
# _______________________ end sign in page _______________________


# _______________________ sign up page _______________________
@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'POST':
        first_name = request.form['first_name']
        last_name = request.form['last_name']
        email = request.form['email'].lower().strip()
        password = request.form['password']
        date_of_birth = parse_date_of_birth(request.form.get('date_of_birth'))
        if not date_of_birth:
            flash('Please enter a valid date of birth.', 'error')
            return redirect('/signup')
        hashed_password = generate_password_hash(password)

        conn = get_user_conn()
        cursor = conn.cursor()

        # Check if email already exists
        cursor.execute('SELECT COUNT(*) FROM users WHERE email = ?', (email,))
        user_exists = cursor.fetchone()[0] > 0

        if not is_valid_name(first_name):
            flash('Please enter your first name.', 'error')
            return redirect('/signup')
        if not is_valid_name(last_name):
            flash('Please enter your last name.', 'error')
            return redirect('/signup')
        if not is_valid_email(email):
            flash('Please enter a valid email address.', 'error')
            return redirect('/signup')
        password_error = get_password_error(password)
        if password_error:
            flash(password_error, 'error')
            return redirect('/signup')
        if user_exists:
            flash('An account with this email already exists.', 'error')
        else:
            cursor.execute(
                'INSERT INTO users (first_name, last_name, email, password, date_of_birth, is_verified) VALUES (?, ?, ?, ?, ?, 1)',
                (first_name.strip(), last_name.strip(), email, hashed_password, date_of_birth)
            )
            conn.commit()
            user_id = cursor.lastrowid
            conn.close()
            session['user_id'] = user_id
            session['first_name'] = first_name.strip()
            session['email'] = email
            flash('Welcome to Spoonie!', 'success')
            return redirect('/')
        conn.close()
    return render_template('signup.html', today=date.today().isoformat())
# _______________________ end sign up page _______________________





# _______________________ sign out page _______________________
@app.route('/signout')
def signout():
    session.clear()
    flash('You have been signed out.', 'success')
    return redirect('/')
# _______________________ end sign out page _______________________


# _______________________ account page _______________________
@app.route('/account')
def account():
    if not session.get('user_id'):
        return redirect('/signin')

    conn = get_user_conn()
    cursor = conn.cursor()
    cursor.execute(
        'SELECT first_name, last_name, email, date_of_birth FROM users WHERE id = ?',
        (session['user_id'],)
    )
    user = cursor.fetchone()
    conn.close()

    dob_display = None
    if user[3]:
        try:
            dob_display = date.fromisoformat(user[3]).strftime('%d %B %Y')
        except ValueError:
            dob_display = None

    user_info = {
        'first_name': user[0],
        'last_name': user[1],
        'email': user[2],
        'date_of_birth': user[3] or '',
        'date_of_birth_display': dob_display,
    }
    return render_template('account.html', user_info=user_info, today=date.today().isoformat())


@app.route('/update_account', methods=['POST'])
def update_account():
    if not session.get('user_id'):
        return redirect('/signin')

    first_name = request.form.get('first_name', '').strip()
    last_name = request.form.get('last_name', '').strip()
    # Email is deliberately not editable: it is the sign-in identifier.
    new_password = request.form.get('new_password', '')
    dob_raw = request.form.get('date_of_birth', '').strip()

    if not is_valid_name(first_name) or not is_valid_name(last_name):
        flash('Please enter a valid name.', 'error')
        return redirect('/account')

    # Date of birth is optional; blank clears it
    date_of_birth = None
    if dob_raw:
        date_of_birth = parse_date_of_birth(dob_raw)
        if not date_of_birth:
            flash('Please enter a valid date of birth.', 'error')
            return redirect('/account')

    conn = get_user_conn()
    cursor = conn.cursor()

    if new_password:
        password_error = get_password_error(new_password)
        if password_error:
            flash(password_error, 'error')
            conn.close()
            return redirect('/account')
        cursor.execute(
            'UPDATE users SET first_name=?, last_name=?, date_of_birth=?, password=? WHERE id=?',
            (first_name, last_name, date_of_birth, generate_password_hash(new_password), session['user_id'])
        )
    else:
        cursor.execute(
            'UPDATE users SET first_name=?, last_name=?, date_of_birth=? WHERE id=?',
            (first_name, last_name, date_of_birth, session['user_id'])
        )

    conn.commit()
    conn.close()
    session['first_name'] = first_name
    flash('Account updated successfully.', 'success')
    return redirect('/account')
# _______________________ end account page _______________________


# Admin-only: manually verify an account by email
@app.route('/admin/verify_user', methods=['POST'])
def admin_verify_user():
    if session.get('email') != ADMIN_EMAIL:
        flash('Unauthorised.', 'error')
        return redirect('/')
    email = request.form.get('email', '').lower().strip()
    conn = get_user_conn()
    cursor = conn.cursor()
    cursor.execute(
        'UPDATE users SET is_verified = 1, verification_token = NULL, token_expires_at = NULL WHERE email = ?',
        (email,)
    )
    conn.commit()
    conn.close()
    flash(f'{email} has been manually verified.', 'success')
    return redirect('/contact')


if __name__ == '__main__':
    debug = os.environ.get('FLASK_DEBUG', 'false').lower() == 'true'
    app.run(debug=debug)
