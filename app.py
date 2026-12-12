from flask import Flask, render_template, request, redirect, url_for, session, flash, send_file
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
import re
import os
import secrets
import hashlib
import smtplib
from email.message import EmailMessage
from io import BytesIO
from datetime import datetime, date, timedelta
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable, Image, KeepTogether
from reportlab.graphics.shapes import Drawing, String
from reportlab.graphics.charts.lineplots import LinePlot
from reportlab.graphics.charts.legends import Legend
from reportlab.graphics.widgets.markers import makeMarker
from xml.sax.saxutils import escape as xml_escape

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

@app.context_processor
def inject_current_year():
    # Used by the footer's © line so it never goes out of date
    return {'current_year': date.today().year}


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

    # Allergies table
    cursor.execute('''CREATE TABLE IF NOT EXISTS allergies (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        allergen TEXT NOT NULL,
        allergy_type TEXT NOT NULL,
        reaction TEXT NULL,
        severity TEXT NULL,
        notes TEXT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id)
    )''')

    # Migrate: real-world dates, not just when the record was typed in.
    #   conditions.diagnosed_on: 'YYYY' or 'YYYY-MM' (people rarely know the exact day)
    #   medications.started_on / stopped_on: 'YYYY-MM-DD'
    for col in [
        'ALTER TABLE conditions ADD COLUMN diagnosed_on TEXT NULL',
        'ALTER TABLE medications ADD COLUMN started_on TEXT NULL',
        'ALTER TABLE medications ADD COLUMN stopped_on TEXT NULL',
    ]:
        try:
            cursor.execute(col)
        except sqlite3.OperationalError:
            pass

    # Password reset links (only a hash of each link's token is stored)
    cursor.execute('''CREATE TABLE IF NOT EXISTS password_resets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        expires_at TEXT NOT NULL,
        used INTEGER NOT NULL DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id)
    )''')

    # Migrate: "No known allergies" is a real answer, different from not filling it in
    try:
        cursor.execute('ALTER TABLE users ADD COLUMN no_known_allergies INTEGER NOT NULL DEFAULT 0')
    except sqlite3.OperationalError:
        pass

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


# _______________________ sending emails _______________________
# Set these environment variables to send real emails (e.g. through Gmail):
#   MAIL_USERNAME  - the sending address, e.g. spoonie.chronic.manager@gmail.com
#   MAIL_PASSWORD  - a Gmail *App Password* (not the normal account password)
#   MAIL_SERVER    - optional, default smtp.gmail.com
#   MAIL_PORT      - optional, default 465 (SSL)
#   SITE_URL       - the site's public address used in email links, e.g. https://spoonie.app
# Without MAIL_USERNAME / MAIL_PASSWORD, emails are printed in the terminal instead,
# so verification and password resets can be tested locally.
VERIFY_LINK_HOURS = 24
RESET_LINK_HOURS = 1
EMAIL_COOLDOWN_SECONDS = 60


def send_email(to_address, subject, text_body):
    """Send a plain-text email. Returns True if it was sent (or printed in dev mode)."""
    username = os.environ.get('MAIL_USERNAME')
    password = os.environ.get('MAIL_PASSWORD')
    if not username or not password:
        print('\n' + '=' * 70)
        print('EMAIL (not sent: MAIL_USERNAME / MAIL_PASSWORD are not set)')
        print(f'To: {to_address}\nSubject: {subject}\n')
        print(text_body)
        print('=' * 70 + '\n', flush=True)
        return True

    message = EmailMessage()
    message['Subject'] = subject
    message['From'] = f"Spoonie <{os.environ.get('MAIL_FROM', username)}>"
    message['To'] = to_address
    message.set_content(text_body)
    try:
        server = os.environ.get('MAIL_SERVER', 'smtp.gmail.com')
        port = int(os.environ.get('MAIL_PORT', '465'))
        with smtplib.SMTP_SSL(server, port, timeout=15) as smtp:
            smtp.login(username, password)
            smtp.send_message(message)
        return True
    except (smtplib.SMTPException, OSError) as error:
        app.logger.error('Could not send email to %s: %s', to_address, error)
        return False


def site_link(path):
    """Full link for emails. Uses SITE_URL when set, so links can't be pointed at
    another website by a forged Host header; falls back to this request's address locally."""
    base = os.environ.get('SITE_URL') or request.host_url
    return base.rstrip('/') + path


def new_token():
    """(token for the link, hash to store). Only the hash goes in the database."""
    token = secrets.token_urlsafe(32)
    return token, hash_token(token)


def hash_token(token):
    return hashlib.sha256((token or '').encode()).hexdigest()


def send_verification_email(cursor, user_id, email, first_name):
    """Create a fresh verification link for the user and email it."""
    token, token_hash = new_token()
    expires = (datetime.now() + timedelta(hours=VERIFY_LINK_HOURS)).isoformat(timespec='seconds')
    cursor.execute(
        'UPDATE users SET verification_token = ?, token_expires_at = ? WHERE id = ?',
        (token_hash, expires, user_id)
    )
    link = site_link(f'/verify/{token}')
    return send_email(email, 'Verify your Spoonie email', (
        f'Hi {first_name},\n\n'
        f'Welcome to Spoonie! Please confirm your email address by opening this link:\n\n{link}\n\n'
        f'The link works for {VERIFY_LINK_HOURS} hours.\n\n'
        "If you didn't create a Spoonie account, you can ignore this email.\n\n"
        '- Spoonie'
    ))


def parse_stamp(value):
    """Stored expiry time -> local datetime, or None. Handles older values saved with a
    time zone (e.g. '...+00:00') as well as the plain local times saved now."""
    try:
        stamp = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    if stamp.tzinfo is not None:
        stamp = stamp.astimezone().replace(tzinfo=None)
    return stamp


def link_expired(expires_at):
    stamp = parse_stamp(expires_at)
    return stamp is None or stamp < datetime.now()


def sent_too_recently(expires_at, lifetime_hours):
    """True if a link was sent less than EMAIL_COOLDOWN_SECONDS ago (stops email spamming)."""
    stamp = parse_stamp(expires_at)
    if stamp is None:
        return False
    sent_at = stamp - timedelta(hours=lifetime_hours)
    return datetime.now() - sent_at < timedelta(seconds=EMAIL_COOLDOWN_SECONDS)


# _______________________ real-world dates (diagnosed, started, stopped) _______________________
MONTH_NAMES = ['January', 'February', 'March', 'April', 'May', 'June', 'July',
               'August', 'September', 'October', 'November', 'December']


def parse_past_date(value):
    """'YYYY-MM-DD' from a date box -> (date or None, error or None). Blank is allowed."""
    value = (value or '').strip()
    if not value:
        return None, None
    try:
        day = date.fromisoformat(value)
    except ValueError:
        return None, 'Please enter a valid date.'
    if day.year < 1900:
        return None, 'Please enter a valid date.'
    if day > date.today():
        return None, "Dates can't be in the future."
    return day, None


def read_diagnosed(year_raw, month_raw):
    """Year (required if anything is given) + optional month -> ('YYYY' / 'YYYY-MM' or None, error)."""
    year_raw = (year_raw or '').strip()
    month_raw = (month_raw or '').strip()
    if not year_raw:
        if month_raw:
            return None, 'Please add the year you were diagnosed, not just the month.'
        return None, None
    try:
        year = int(year_raw)
        month = int(month_raw) if month_raw else None
    except ValueError:
        return None, 'Please enter a valid diagnosis date.'
    today = date.today()
    if not 1900 <= year <= today.year or (month is not None and not 1 <= month <= 12):
        return None, 'Please enter a valid diagnosis date.'
    if month and (year, month) > (today.year, today.month):
        return None, "The diagnosis date can't be in the future."
    return (f'{year:04d}-{month:02d}' if month else f'{year:04d}'), None


@app.template_filter('diagnosed')
def format_diagnosed(value, fallback='Not recorded'):
    """'2019-03' -> 'March 2019', '2019' -> '2019'."""
    if not value:
        return fallback
    try:
        if len(value) == 7:
            return f'{MONTH_NAMES[int(value[5:7]) - 1]} {value[:4]}'
        return value[:4]
    except (ValueError, IndexError):
        return fallback


@app.template_filter('day')
def format_day(value, fallback='Not recorded'):
    """'2024-03-12' -> '12 Mar 2024'."""
    try:
        return date.fromisoformat(value).strftime('%d %b %Y')
    except (TypeError, ValueError):
        return fallback


def get_medication_history(cursor, user_id, start=None, end=None):
    """(current, stopped) medication lists for the summary page and PDF.
    With a period, stopped medications are limited to those stopped within it."""
    cursor.execute(
        '''SELECT m.name, m.dose, m.frequency, c.condition_name, m.started_on, m.stopped_on, m.is_active
           FROM medications m
           LEFT JOIN conditions c ON c.id = m.condition_id AND c.user_id = m.user_id
           WHERE m.user_id = ?
           ORDER BY m.name COLLATE NOCASE''',
        (user_id,)
    )
    current, stopped = [], []
    for r in cursor.fetchall():
        med = {'name': r[0], 'dose': r[1] or '', 'frequency': r[2] or '', 'condition_name': r[3] or '',
               'started_on': r[4] or '', 'stopped_on': r[5] or ''}
        if r[6]:
            current.append(med)
        elif start is None:
            stopped.append(med)
        elif med['stopped_on'] and start.isoformat() <= med['stopped_on'] <= end.isoformat():
            stopped.append(med)
    # Most recently stopped first
    stopped.sort(key=lambda m: m['stopped_on'], reverse=True)
    return current, stopped


def was_taking_on(is_active, started_on, stopped_on, day):
    """Whether a medication was being taken on a given day, using its start/stop dates.
    A missing start date counts as 'always'; a stopped medication with no stop date
    (stopped before dates were recorded) only counts if it's still active."""
    if started_on and date.fromisoformat(started_on) > day:
        return False
    if is_active:
        return True
    return bool(stopped_on) and date.fromisoformat(stopped_on) >= day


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

        # Fetch flare ups, newest first
        cursor.execute(
            'SELECT id, begin_time, end_time, flareup_comment FROM flare_ups WHERE user_id = ? '
            'ORDER BY begin_time DESC, id DESC',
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
def validate_flare_up_times(begin_raw, end_raw):
    """Check a flare up's start/end times. Returns (begin, end, error) with times as 'YYYY-MM-DDTHH:MM'."""
    if not begin_raw or not end_raw:
        return None, None, 'Please provide both start and end times.'
    try:
        begin = datetime.fromisoformat(begin_raw.strip())
        end = datetime.fromisoformat(end_raw.strip())
    except ValueError:
        return None, None, 'Please enter valid start and end times.'
    if end < begin:
        return None, None, 'The flare up can’t end before it starts. Please check the end time.'
    return begin.strftime('%Y-%m-%dT%H:%M'), end.strftime('%Y-%m-%dT%H:%M'), None


@app.route('/log_flareups', methods=['POST'])
def log_flareups():
    if not session.get('user_id'):
        flash('Please sign in to log flare ups.', 'error')
        return redirect('/signup')

    comment = request.form.get('flareup_information', '')
    begin_time, end_time, time_error = validate_flare_up_times(
        request.form.get('flare_up_begun'), request.form.get('flare_up_end'))
    if time_error:
        flash(time_error, 'error')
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

    # Regular (scheduled) medications being taken on the chosen day (using their
    # start/stop dates), plus any already recorded on this day
    cursor.execute(
        '''SELECT id, name, dose, frequency, is_active, started_on, stopped_on FROM medications
           WHERE user_id = ? ORDER BY name COLLATE NOCASE''',
        (user_id,)
    )
    regular_meds = [
        {'id': r[0], 'name': r[1], 'dose': r[2] or '', 'frequency': r[3] or '', 'is_active': bool(r[4])}
        for r in cursor.fetchall()
        if r[0] in med_statuses
        or (r[3] != AS_NEEDED and was_taking_on(r[4], r[5], r[6], selected_date))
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
        'SELECT first_name, last_name, email, date_of_birth FROM users WHERE id = ?',
        (session['user_id'],)
    )
    user = cursor.fetchone()
    if not user:
        # Signed in to an account that no longer exists
        conn.close()
        session.clear()
        flash('Please sign in again.', 'error')
        return redirect('/signin')
    user_info = {
        'first_name': user[0],
        'last_name': user[1],
        'email': user[2],
        'date_of_birth': format_date_of_birth(user[3]),
    }
    allergies = get_allergies(cursor, session['user_id'])
    no_known_allergies = has_no_known_allergies(cursor, session['user_id'])

    # Get user conditions (with when they were diagnosed)
    cursor.execute(
        'SELECT condition_name, triggers, important_information, diagnosed_on FROM conditions WHERE user_id = ? ORDER BY created_at',
        (session['user_id'],)
    )
    conditions = cursor.fetchall()
    current_meds, stopped_meds = get_medication_history(cursor, session['user_id'])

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

    return render_template('summary.html', user_info=user_info, conditions=conditions, flare_ups=flare_ups,
                           allergies=allergies, no_known_allergies=no_known_allergies,
                           current_meds=current_meds, stopped_meds=stopped_meds)


PERIOD_PRESETS = {'7d': 7, '30d': 30, '3m': 91, '6m': 182, '1y': 365}


def resolve_period(args):
    """Work out the (start, end, error) date range for the summary PDF.
    start/end are None for 'all time'."""
    today = date.today()
    period = args.get('period', 'all')

    if period in PERIOD_PRESETS:
        # "Last 7 days" = today plus the 6 days before it
        return today - timedelta(days=PERIOD_PRESETS[period] - 1), today, None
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


PAIN_COLOUR = colors.HexColor('#c0392b')
ENERGY_COLOUR = colors.HexColor('#1b766c')
MOOD_COLOUR = colors.HexColor('#6b4fa3')
SLEEP_COLOUR = colors.HexColor('#2a7183')


def safe_text(value, fallback='-'):
    """Escape user-entered text for a reportlab Paragraph (which treats < and & as markup)."""
    if value is None or value == '':
        return fallback
    return xml_escape(str(value)).replace('\n', '<br/>')


def format_date_of_birth(value):
    """'1995-04-12' -> '12 April 1995 (age 31)', or 'Not provided'."""
    try:
        dob = date.fromisoformat(value or '')
    except ValueError:
        return 'Not provided'
    today = date.today()
    age = today.year - dob.year - ((today.month, today.day) < (dob.month, dob.day))
    return f"{dob.strftime('%d %B %Y')} (age {age})"


def make_line_chart(series, first_day, last_day, y_min, y_max, y_step, width, height=200, y_note=None):
    """Line chart of daily values.

    series: list of (label, colour, [(date, value), ...]).
    Days without a value leave a gap in the line instead of joining across missing days.
    """
    drawing = Drawing(width, height)
    plot = LinePlot()
    plot.x, plot.y = 36, 30
    plot.width, plot.height = width - 50, height - 62

    x_start, x_end = first_day.toordinal(), last_day.toordinal()
    if x_start == x_end:
        x_start, x_end = x_start - 1, x_end + 1
    span = x_end - x_start

    # Split each series into runs of consecutive days so gaps aren't drawn as lines
    data, line_colours = [], []
    for _, colour, points in series:
        run = []
        for d, v in points:
            x = d.toordinal()
            if run and x - run[-1][0] > 1:
                data.append(run)
                line_colours.append(colour)
                run = []
            run.append((x, v))
        if run:
            data.append(run)
            line_colours.append(colour)

    if not data:
        return None

    plot.data = data
    marker_size = 3.5 if span <= 45 else 2.5 if span <= 120 else 1.5
    for i, colour in enumerate(line_colours):
        plot.lines[i].strokeColor = colour
        plot.lines[i].strokeWidth = 1.6
        plot.lines[i].symbol = makeMarker('FilledCircle', size=marker_size)
        plot.lines[i].symbol.fillColor = colour
        plot.lines[i].symbol.strokeColor = colour

    # X axis: dates, about 6 evenly spaced labels
    plot.xValueAxis.valueMin = x_start
    plot.xValueAxis.valueMax = x_end
    tick_step = max(1, -(-span // 6))  # whole days between labels, about 6 labels
    plot.xValueAxis.valueSteps = list(range(x_start, x_end + 1, tick_step))
    date_format = '%d %b' if span <= 200 else '%b %Y'
    plot.xValueAxis.labelTextFormat = lambda v: date.fromordinal(int(v)).strftime(date_format)
    plot.xValueAxis.labels.fontName = 'Helvetica'
    plot.xValueAxis.labels.fontSize = 7.5
    plot.xValueAxis.labels.fillColor = colors.HexColor('#444444')
    plot.xValueAxis.strokeColor = colors.HexColor('#999999')

    # Y axis: fixed scale so charts from different periods are comparable
    plot.yValueAxis.valueMin = y_min
    plot.yValueAxis.valueMax = y_max
    plot.yValueAxis.valueStep = y_step
    plot.yValueAxis.labelTextFormat = '%d'
    plot.yValueAxis.labels.fontName = 'Helvetica'
    plot.yValueAxis.labels.fontSize = 7.5
    plot.yValueAxis.labels.fillColor = colors.HexColor('#444444')
    plot.yValueAxis.strokeColor = colors.HexColor('#999999')
    plot.yValueAxis.visibleGrid = True
    plot.yValueAxis.gridStrokeColor = colors.HexColor('#e2e2e2')
    plot.yValueAxis.gridStrokeWidth = 0.5
    plot.yValueAxis.gridStart = plot.x
    plot.yValueAxis.gridEnd = plot.x + plot.width
    drawing.add(plot)

    # Legend across the top
    legend = Legend()
    legend.alignment = 'right'
    legend.x = plot.x
    legend.y = height - 8
    legend.columnMaximum = 1
    legend.deltax = 95
    legend.dx = 10
    legend.dy = 6
    legend.fontSize = 8.5
    legend.fontName = 'Helvetica'
    legend.strokeColor = None
    legend.swdx = 6
    legend.colorNamePairs = [(colour, label) for label, colour, points in series if points]
    drawing.add(legend)

    if y_note:
        drawing.add(String(width - 4, height - 14, y_note, fontName='Helvetica', fontSize=7.5,
                           fillColor=colors.HexColor('#666666'), textAnchor='end'))
    return drawing


def build_checkin_section(cursor, user_id, start, end, styles):
    """Flowables for the Daily Check-Ins part of the summary PDF."""
    heading_style, sub_heading_style, cell_style, small_cell_style, header_cell_style, small_header_style, \
        make_table_style, usable_width = styles

    sql = '''SELECT id, checkin_date, pain, energy, mood, sleep_hours, sleep_quality, exercise, notes
             FROM checkins WHERE user_id = ?'''
    params = [user_id]
    if start:
        sql += ' AND checkin_date BETWEEN ? AND ?'
        params += [start.isoformat(), end.isoformat()]
    cursor.execute(sql + ' ORDER BY checkin_date', params)
    rows = cursor.fetchall()

    heading = Paragraph('Daily Check-Ins', heading_style)
    if not rows:
        return [heading, Paragraph(
            'No check-ins recorded in this period.' if start else 'No check-ins recorded yet.', cell_style)]
    elements = []

    checkins = [{
        'id': r[0], 'date': date.fromisoformat(r[1]), 'pain': r[2], 'energy': r[3], 'mood': r[4],
        'sleep_hours': r[5], 'sleep_quality': r[6], 'exercise': r[7], 'notes': r[8],
    } for r in rows]

    # Medication records for these check-ins
    ids = [c['id'] for c in checkins]
    placeholders = ','.join('?' * len(ids))
    cursor.execute(f'''
        SELECT cm.checkin_id, m.name, cm.status
        FROM checkin_medications cm
        JOIN medications m ON m.id = cm.medication_id AND m.user_id = ?
        WHERE cm.checkin_id IN ({placeholders})
        ORDER BY m.name COLLATE NOCASE
    ''', [user_id, *ids])
    meds_by_checkin, med_totals = {}, {}
    for checkin_id, name, status in cursor.fetchall():
        meds_by_checkin.setdefault(checkin_id, []).append((name, status))
        med_totals.setdefault(name, {'taken': 0, 'partly': 0, 'missed': 0})[status] += 1

    first_day = start or checkins[0]['date']
    last_day = end or checkins[-1]['date']
    days_in_period = (last_day - first_day).days + 1

    def values(key):
        return [c[key] for c in checkins if c[key] is not None]

    def avg(vals):
        return f'{sum(vals) / len(vals):.1f}' if vals else '-'

    # ---- Overview ----
    pain, energy, mood, sleep_q = values('pain'), values('energy'), values('mood'), values('sleep_quality')
    overview = [
        ('Check-ins recorded', f'{len(checkins)} of {days_in_period} day{"s" if days_in_period != 1 else ""} in this period'),
    ]
    if pain:
        overview.append(('Pain (0–10)',
                         f'Average {avg(pain)} · lowest {min(pain)} · highest {max(pain)} · '
                         f'{sum(1 for v in pain if v >= 7)} day(s) at 7 or above'))
    if energy:
        overview.append(('Energy (0–10)',
                         f'Average {avg(energy)} · lowest {min(energy)} · highest {max(energy)} · '
                         f'{sum(1 for v in energy if v <= 3)} day(s) at 3 or below'))
    if mood:
        overview.append(('Mood (1–5)',
                         f'Average {avg(mood)} ({MOOD_LABELS[round(sum(mood) / len(mood))]}) · '
                         f'{sum(1 for v in mood if v <= 2)} low or very low day(s)'))
    sleep_hours = values('sleep_hours')
    if sleep_hours or sleep_q:
        parts = []
        if sleep_hours:
            most_common = max(SLEEP_HOURS_OPTIONS, key=sleep_hours.count)
            parts.append(f'Most often {most_common}')
            short = sum(1 for v in sleep_hours if v in ('Less than 4 hours', '4-5 hours', '5-6 hours'))
            parts.append(f'{short} night(s) under 6 hours')
        if sleep_q:
            parts.append(f'average quality {avg(sleep_q)} / 5')
        overview.append(('Sleep', ' · '.join(parts)))
    exercise = values('exercise')
    if exercise:
        overview.append(('Exercise / activity',
                         ' · '.join(f'{opt}: {exercise.count(opt)}' for opt in EXERCISE_OPTIONS if exercise.count(opt))))
    if med_totals:
        taken = sum(t['taken'] for t in med_totals.values())
        partly = sum(t['partly'] for t in med_totals.values())
        missed = sum(t['missed'] for t in med_totals.values())
        total = taken + partly + missed
        overview.append(('Regular medications',
                         f'{round(100 * taken / total)}% of recorded doses taken · '
                         f'{partly} partly taken · {missed} missed'))

    overview_table = Table(
        [[Paragraph(f'<b>{k}</b>', cell_style), Paragraph(v, cell_style)] for k, v in overview],
        colWidths=[1.7 * inch, usable_width - 1.7 * inch]
    )
    overview_table.setStyle(TableStyle([
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('TOPPADDING', (0, 0), (-1, -1), 5),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
        ('LINEBELOW', (0, 0), (-1, -1), 0.5, colors.HexColor('#2BB3A3')),
    ]))
    # Keep the section heading on the same page as the overview
    elements.append(KeepTogether([heading, Paragraph('Overview', sub_heading_style), overview_table]))
    elements.append(Spacer(1, 12))
    # Charts start at the first check-in, so a long period with recent data isn't squashed to one edge
    chart_first_day = max(first_day, checkins[0]['date'])
    note = 'Gaps in a line are days with no check-in for that measure.'
    if chart_first_day > first_day:
        note += f" Graphs start at your first check-in in this period ({chart_first_day.strftime('%d %B %Y')})."
    gap_note = Paragraph(f'<i>{note}</i>', small_cell_style)

    # ---- Charts ----
    pain_energy = make_line_chart(
        [('Pain', PAIN_COLOUR, [(c['date'], c['pain']) for c in checkins if c['pain'] is not None]),
         ('Energy', ENERGY_COLOUR, [(c['date'], c['energy']) for c in checkins if c['energy'] is not None])],
        chart_first_day, last_day, 0, 10, 2, usable_width, y_note='0 = none · 10 = worst pain / full energy'
    )
    if pain_energy:
        elements.append(KeepTogether([Paragraph('Pain and Energy Over Time', sub_heading_style), pain_energy, gap_note]))
        elements.append(Spacer(1, 14))

    mood_sleep = make_line_chart(
        [('Mood', MOOD_COLOUR, [(c['date'], c['mood']) for c in checkins if c['mood'] is not None]),
         ('Sleep quality', SLEEP_COLOUR, [(c['date'], c['sleep_quality']) for c in checkins if c['sleep_quality'] is not None])],
        chart_first_day, last_day, 1, 5, 1, usable_width, height=170, y_note='1 = very low / very poor · 5 = very good'
    )
    if mood_sleep:
        chart_block = [Paragraph('Mood and Sleep Quality Over Time', sub_heading_style), mood_sleep]
        if not pain_energy:
            chart_block.append(gap_note)
        elements.append(KeepTogether(chart_block))
        elements.append(Spacer(1, 14))

    # ---- Medications taken ----
    if med_totals:
        med_rows = [[Paragraph(h, header_cell_style) for h in ('Medication', 'Taken', 'Partly taken', 'Missed', '% taken')]]
        for name, t in sorted(med_totals.items(), key=lambda kv: kv[0].lower()):
            total = t['taken'] + t['partly'] + t['missed']
            med_rows.append([
                Paragraph(safe_text(name), cell_style),
                Paragraph(str(t['taken']), cell_style),
                Paragraph(str(t['partly']), cell_style),
                Paragraph(str(t['missed']), cell_style),
                Paragraph(f'{round(100 * t["taken"] / total)}%', cell_style),
            ])
        med_table = Table(med_rows, colWidths=[2.3 * inch, 1.0 * inch, 1.1 * inch, 1.0 * inch, 1.1 * inch], repeatRows=1)
        med_table.setStyle(make_table_style())
        elements.append(KeepTogether([Paragraph('Regular Medications Taken', sub_heading_style), med_table]))
        elements.append(Spacer(1, 12))

    # ---- Day by day ----
    status_short = {'taken': 'taken', 'partly': 'partly', 'missed': 'missed'}
    day_rows = [[Paragraph(h, small_header_style) for h in
                 ('Date', 'Pain', 'Energy', 'Mood', 'Sleep', 'Exercise', 'Medications', 'Notes')]]
    for c in reversed(checkins):
        sleep_bits = [c['sleep_hours'] or '']
        if c['sleep_quality']:
            sleep_bits.append(f"({SLEEP_QUALITY_LABELS[c['sleep_quality']].lower()})")
        meds = meds_by_checkin.get(c['id'], [])
        missed_or_partly = [f'{safe_text(n)}: {status_short[s]}' for n, s in meds if s != 'taken']
        if meds and not missed_or_partly:
            meds_text = 'All taken'
        else:
            meds_text = '<br/>'.join(missed_or_partly) or '-'
        day_rows.append([
            Paragraph(c['date'].strftime('%d %b %Y'), small_cell_style),
            Paragraph(str(c['pain']) if c['pain'] is not None else '-', small_cell_style),
            Paragraph(str(c['energy']) if c['energy'] is not None else '-', small_cell_style),
            Paragraph(MOOD_LABELS.get(c['mood'], '-'), small_cell_style),
            Paragraph(safe_text(' '.join(b for b in sleep_bits if b)), small_cell_style),
            Paragraph(safe_text(c['exercise']), small_cell_style),
            Paragraph(meds_text, small_cell_style),
            Paragraph(safe_text(c['notes']), small_cell_style),
        ])
    day_table = Table(
        day_rows,
        colWidths=[0.85 * inch, 0.42 * inch, 0.58 * inch, 0.62 * inch, 0.95 * inch, 0.68 * inch, 0.98 * inch, 1.42 * inch],
        repeatRows=1
    )
    day_style = make_table_style()
    for cmd in (('TOPPADDING', (0, 0), (-1, -1), 4), ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
                ('LEFTPADDING', (0, 0), (-1, -1), 4), ('RIGHTPADDING', (0, 0), (-1, -1), 4)):
        day_style.add(*cmd)
    day_table.setStyle(day_style)
    elements.append(Paragraph('Day by Day', sub_heading_style))
    elements.append(day_table)
    return elements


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
        'SELECT first_name, last_name, email, date_of_birth FROM users WHERE id = ?',
        (session['user_id'],)
    )
    user = cursor.fetchone()
    if not user:
        # Signed in to an account that no longer exists
        conn.close()
        session.clear()
        flash('Please sign in again.', 'error')
        return redirect('/signin')

    # Get user conditions
    cursor.execute(
        'SELECT condition_name, triggers, important_information, diagnosed_on FROM conditions WHERE user_id = ? ORDER BY created_at',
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
    allergies = get_allergies(cursor, session['user_id'])
    no_known_allergies = has_no_known_allergies(cursor, session['user_id'])
    current_meds, stopped_meds = get_medication_history(cursor, session['user_id'], start, end)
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
        period_dates = 'All records'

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
    sub_heading_style = ParagraphStyle(
        'SubHeading', parent=styles['Heading3'], fontSize=11.5, spaceBefore=6, spaceAfter=6,
        textColor=colors.HexColor('#1b766c'), keepWithNext=1
    )
    small_cell_style = ParagraphStyle('SmallCell', parent=styles['Normal'], fontSize=8.5, leading=11)
    small_header_style = ParagraphStyle('SmallHeaderCell', parent=styles['Normal'], fontSize=8.5,
                                        leading=11, textColor=colors.white, fontName='Helvetica-Bold')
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
         Paragraph('Flare Up Log, Stopped Medications and Daily Check-Ins. Allergies, conditions and current '
                   'medications are always included.', cell_style)],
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
        [Paragraph('<b>Name</b>', cell_style), Paragraph(safe_text(f"{user[0]} {user[1]}"), cell_style)],
        [Paragraph('<b>Date of Birth</b>', cell_style), Paragraph(format_date_of_birth(user[3]), cell_style)],
        [Paragraph('<b>Email</b>', cell_style), Paragraph(safe_text(user[2]), cell_style)],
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

    # Allergies (near the top: it's the first thing a doctor looks for)
    elements.append(Paragraph("Allergies", heading_style))
    if allergies:
        col_w = [1.35*inch, 1.2*inch, 1.45*inch, 1.0*inch, 1.5*inch]
        allergy_data = [[
            Paragraph('Allergen', header_cell_style),
            Paragraph('Type', header_cell_style),
            Paragraph('Reaction', header_cell_style),
            Paragraph('Severity', header_cell_style),
            Paragraph('Notes', header_cell_style),
        ]]
        for a in allergies:
            severity = safe_text(a['severity'], 'Not recorded')
            if a['severity'] in ('Severe', 'Anaphylaxis'):
                severity = f'<font color="#c0392b"><b>{severity}</b></font>'
            allergy_data.append([
                Paragraph(f"<b>{safe_text(a['allergen'])}</b>", cell_style),
                Paragraph(safe_text(a['allergy_type']), cell_style),
                Paragraph(safe_text(a['reaction']), cell_style),
                Paragraph(severity, cell_style),
                Paragraph(safe_text(a['notes']), cell_style),
            ])
        allergy_table = Table(allergy_data, colWidths=col_w, repeatRows=1)
        allergy_table.setStyle(make_table_style())
        elements.append(allergy_table)
    elif no_known_allergies:
        elements.append(Paragraph("<b>No known allergies</b>", cell_style))
    else:
        elements.append(Paragraph("Allergies not recorded.", cell_style))
    elements.append(Spacer(1, 16))

    # Conditions
    elements.append(Paragraph("My Conditions", heading_style))
    if conditions:
        col_w = [1.5*inch, 1.25*inch, 1.6*inch, 2.15*inch]
        conditions_data = [[
            Paragraph('Condition', header_cell_style),
            Paragraph('Diagnosed', header_cell_style),
            Paragraph('Triggers', header_cell_style),
            Paragraph('Important Information', header_cell_style),
        ]]
        for c in conditions:
            conditions_data.append([
                Paragraph(safe_text(c[0]), cell_style),
                Paragraph(format_diagnosed(c[3]), cell_style),
                Paragraph(safe_text(c[1]), cell_style),
                Paragraph(safe_text(c[2]), cell_style),
            ])
        conditions_table = Table(conditions_data, colWidths=col_w, repeatRows=1)
        conditions_table.setStyle(make_table_style())
        elements.append(conditions_table)
    else:
        elements.append(Paragraph("No conditions recorded yet.", cell_style))
    elements.append(Spacer(1, 16))

    # Medications: current ones always; stopped ones within the period
    med_heading = Paragraph("Medications", heading_style)
    if current_meds:
        col_w = [1.45*inch, 1.15*inch, 1.25*inch, 1.4*inch, 1.25*inch]
        med_data = [[Paragraph(h, header_cell_style)
                     for h in ('Medication', 'Dose', 'How Often', 'For Condition', 'Started')]]
        for m in current_meds:
            med_data.append([
                Paragraph(safe_text(m['name']), cell_style),
                Paragraph(safe_text(m['dose']), cell_style),
                Paragraph(safe_text(m['frequency']), cell_style),
                Paragraph(safe_text(m['condition_name']), cell_style),
                Paragraph(format_day(m['started_on']), cell_style),
            ])
        current_table = Table(med_data, colWidths=col_w, repeatRows=1)
        current_table.setStyle(make_table_style())
        elements.append(KeepTogether([med_heading, Paragraph('Current', sub_heading_style), current_table]))
    else:
        elements.append(KeepTogether([med_heading, Paragraph("No current medications.", cell_style)]))

    if stopped_meds:
        col_w = [1.6*inch, 1.3*inch, 1.4*inch, 1.1*inch, 1.1*inch]
        stopped_data = [[Paragraph(h, header_cell_style)
                         for h in ('Medication', 'Dose', 'For Condition', 'Started', 'Stopped')]]
        for m in stopped_meds:
            stopped_data.append([
                Paragraph(safe_text(m['name']), cell_style),
                Paragraph(safe_text(m['dose']), cell_style),
                Paragraph(safe_text(m['condition_name']), cell_style),
                Paragraph(format_day(m['started_on']), cell_style),
                Paragraph(format_day(m['stopped_on']), cell_style),
            ])
        stopped_table = Table(stopped_data, colWidths=col_w, repeatRows=1)
        stopped_table.setStyle(make_table_style())
        elements.append(Spacer(1, 10))
        label = f"Stopped — {period_name}" if start else "Stopped"
        elements.append(KeepTogether([Paragraph(label, sub_heading_style), stopped_table]))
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
                Paragraph(safe_text(f[3]), cell_style),
                Paragraph(safe_text(f[4]), cell_style),
                Paragraph(safe_text(f[0].replace('T', ' ') if f[0] else ''), cell_style),
                Paragraph(safe_text(f[1].replace('T', ' ') if f[1] else ''), cell_style),
                Paragraph(safe_text(f[2]), cell_style),
            ])
        flareup_table = Table(flareup_data, colWidths=col_w, repeatRows=1)
        flareup_table.setStyle(make_table_style())
        elements.append(flareup_table)
    else:
        msg = "No flare ups logged in this period." if start else "No flare ups logged yet."
        elements.append(Paragraph(msg, cell_style))
    elements.append(Spacer(1, 16))

    # Daily Check-Ins (overview, charts, medications and day-by-day table)
    conn = get_user_conn()
    elements.extend(build_checkin_section(
        conn.cursor(), session['user_id'], start, end,
        (heading_style, sub_heading_style, cell_style, small_cell_style, header_cell_style,
         small_header_style, make_table_style, usable_width)
    ))
    conn.close()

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

        # Check every diagnosis date first so nothing is half-saved
        diagnosed = {}
        for condition in selected_conditions:
            diagnosed[condition], error = read_diagnosed(
                request.form.get(f'diag_year_{condition}'), request.form.get(f'diag_month_{condition}'))
            if error:
                flash(f'{condition}: {error}', 'error')
                return redirect(url_for('conditions'))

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
                        '''INSERT INTO conditions (user_id, condition_name, triggers, important_information, diagnosed_on)
                           VALUES (?, ?, ?, ?, ?)''',
                        (session['user_id'], condition, trigger_text, important_info_text, diagnosed[condition])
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
            'SELECT id, condition_name, triggers, important_information, diagnosed_on FROM conditions WHERE user_id = ?',
            (session['user_id'],)
        )
        rows = cursor.fetchall()
        # (id, name, triggers, important_info, diagnosed_on)
        user_conditions = [(row[0], row[1], row[2] or '', row[3] or '', row[4] or '') for row in rows]
        user_condition_names = [row[1] for row in rows]
        conn.close()

    return render_template(
        'conditions.html',
        all_conditions=CHRONIC_CONDITIONS,
        user_conditions=user_conditions,
        user_condition_names=user_condition_names,
        month_names=MONTH_NAMES,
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
    diagnosed_on, error = read_diagnosed(request.form.get('diag_year'), request.form.get('diag_month'))
    if error:
        flash(error, 'error')
        return redirect(url_for('conditions'))

    conn = get_user_conn()
    cursor = conn.cursor()
    cursor.execute(
        '''UPDATE conditions SET triggers = ?, important_information = ?, diagnosed_on = ?
           WHERE id = ? AND user_id = ?''',
        (triggers, important_info, diagnosed_on, item_id, session['user_id'])
    )
    conn.commit()
    conn.close()
    flash('Condition updated.', 'success')
    return redirect('/conditions')


@app.route('/edit_flareup/<int:item_id>', methods=['POST'])
def edit_flareup(item_id):
    if not session.get('user_id'):
        return redirect('/signin')

    comment = request.form.get('flareup_information', '')
    selected_condition_ids = request.form.getlist('condition_ids')
    begin_time, end_time, time_error = validate_flare_up_times(
        request.form.get('flare_up_begun'), request.form.get('flare_up_end'))
    if time_error:
        flash(time_error, 'error')
        return redirect('/log')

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

ALLERGY_TYPES = ['Medication', 'Food', 'Environmental', 'Other']
ALLERGY_SEVERITIES = ['Mild', 'Moderate', 'Severe', 'Anaphylaxis']


def get_allergies(cursor, user_id):
    """The user's allergies, most severe first."""
    cursor.execute(
        '''SELECT id, allergen, allergy_type, reaction, severity, notes
           FROM allergies WHERE user_id = ?
           ORDER BY CASE severity
                        WHEN 'Anaphylaxis' THEN 0 WHEN 'Severe' THEN 1
                        WHEN 'Moderate' THEN 2 WHEN 'Mild' THEN 3 ELSE 4 END,
                    allergen COLLATE NOCASE''',
        (user_id,)
    )
    return [
        {'id': r[0], 'allergen': r[1], 'allergy_type': r[2], 'reaction': r[3] or '',
         'severity': r[4] or '', 'notes': r[5] or ''}
        for r in cursor.fetchall()
    ]


def has_no_known_allergies(cursor, user_id):
    cursor.execute('SELECT no_known_allergies FROM users WHERE id = ?', (user_id,))
    row = cursor.fetchone()
    return bool(row and row[0])


def matching_allergies(med_name, allergies):
    """Allergens whose name appears in the medication name (or the other way round).
    A simple name check, so it can't spot related drugs (e.g. penicillin vs amoxicillin)."""
    name = (med_name or '').lower().strip()
    matches = []
    for allergy in allergies:
        allergen = allergy['allergen'].lower().strip()
        if len(allergen) >= 3 and (allergen in name or (len(name) >= 3 and name in allergen)):
            matches.append(allergy['allergen'])
    return matches


def flash_allergy_warning(cursor, med_name):
    matches = matching_allergies(med_name, get_allergies(cursor, session['user_id']))
    if matches:
        flash(f"Warning: you've recorded an allergy to {', '.join(matches)}. "
              f"Please check {med_name} with your doctor or pharmacist.", 'warning')


def read_allergy_form():
    """Read and validate the allergy form. Returns (values, error)."""
    allergen = request.form.get('allergen', '').strip()
    allergy_type = request.form.get('allergy_type', '').strip()
    reaction = request.form.get('reaction', '').strip()
    severity = request.form.get('severity', '').strip()
    notes = request.form.get('notes', '').strip()

    if not allergen:
        return None, 'Please enter what you are allergic to.'
    if len(allergen) > 100 or len(reaction) > 200 or len(notes) > 1000:
        return None, 'One of the fields is too long.'
    if allergy_type not in ALLERGY_TYPES:
        return None, 'Please choose the type of allergy.'
    if severity and severity not in ALLERGY_SEVERITIES:
        return None, 'Please choose a valid severity.'

    return {
        'allergen': allergen,
        'allergy_type': allergy_type,
        'reaction': reaction or None,
        'severity': severity or None,
        'notes': notes or None,
    }, None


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

    started_on, error = parse_past_date(request.form.get('started_on'))
    if error:
        return None, f'Start date: {error}'
    # The stop date is only on the form for medications that have been stopped
    stopped_on = None
    if 'stopped_on' in request.form:
        stopped_on, error = parse_past_date(request.form.get('stopped_on'))
        if error:
            return None, f'Stop date: {error}'
        if started_on and stopped_on and stopped_on < started_on:
            return None, 'The stop date must be on or after the start date.'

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
        'started_on': started_on.isoformat() if started_on else None,
        'has_stop_field': 'stopped_on' in request.form,
        'stopped_on': stopped_on.isoformat() if stopped_on else None,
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
                '''INSERT INTO medications (user_id, name, dose, frequency, condition_id, notes, started_on)
                   VALUES (?, ?, ?, ?, ?, ?, ?)''',
                (session['user_id'], values['name'], values['dose'], values['frequency'],
                 values['condition_id'], values['notes'], values['started_on'])
            )
            conn.commit()
            flash(f"{values['name']} added.", 'success')
            flash_allergy_warning(cursor, values['name'])
        conn.close()
        return redirect('/medications')

    cursor.execute(
        '''SELECT m.id, m.name, m.dose, m.frequency, m.condition_id, c.condition_name, m.notes, m.is_active,
                  m.started_on, m.stopped_on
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
            'is_active': bool(r[7]), 'started_on': r[8] or '', 'stopped_on': r[9] or '',
        }
        for r in cursor.fetchall()
    ]

    cursor.execute(
        'SELECT id, condition_name FROM conditions WHERE user_id = ? ORDER BY condition_name COLLATE NOCASE',
        (session['user_id'],)
    )
    user_conditions = cursor.fetchall()

    allergies = get_allergies(cursor, session['user_id'])
    no_known_allergies = has_no_known_allergies(cursor, session['user_id'])
    conn.close()

    # Flag any medication whose name matches a recorded allergy
    for m in meds:
        m['allergy_matches'] = matching_allergies(m['name'], allergies)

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
        allergies=allergies,
        no_known_allergies=no_known_allergies and not allergies,
        allergy_types=ALLERGY_TYPES,
        allergy_severities=ALLERGY_SEVERITIES,
        today=date.today().isoformat(),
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
        '''UPDATE medications SET name = ?, dose = ?, frequency = ?, condition_id = ?, notes = ?, started_on = ?
           WHERE id = ? AND user_id = ?''',
        (values['name'], values['dose'], values['frequency'], values['condition_id'],
         values['notes'], values['started_on'], med_id, session['user_id'])
    )
    if values['has_stop_field']:
        cursor.execute(
            'UPDATE medications SET stopped_on = ? WHERE id = ? AND user_id = ? AND is_active = 0',
            (values['stopped_on'], med_id, session['user_id'])
        )
    conn.commit()
    flash('Medication updated.', 'success')
    flash_allergy_warning(cursor, values['name'])
    conn.close()
    return redirect('/medications')


@app.route('/toggle_medication/<int:med_id>', methods=['POST'])
def toggle_medication(med_id):
    if not session.get('user_id'):
        return redirect('/signin')

    # The date they stopped (or restarted) it; today if not given
    day, error = parse_past_date(request.form.get('date'))
    if error:
        flash(error, 'error')
        return redirect('/medications')
    day = day or date.today()

    conn = get_user_conn()
    cursor = conn.cursor()
    cursor.execute(
        'SELECT name, is_active, started_on, stopped_on FROM medications WHERE id = ? AND user_id = ?',
        (med_id, session['user_id'])
    )
    med = cursor.fetchone()
    if not med:
        conn.close()
        return redirect('/medications')
    name, is_active, started_on, stopped_on = med

    if is_active:
        # Stopping: can't stop before it was started
        if started_on and day < date.fromisoformat(started_on):
            conn.close()
            flash(f"The stop date can't be before you started {name} ({format_day(started_on)}).", 'error')
            return redirect('/medications')
        cursor.execute(
            'UPDATE medications SET is_active = 0, stopped_on = ? WHERE id = ? AND user_id = ?',
            (day.isoformat(), med_id, session['user_id'])
        )
        message = f'{name} marked as stopped on {format_day(day.isoformat())}.'
    else:
        # Restarting is a new course, so it gets a new start date
        if stopped_on and day < date.fromisoformat(stopped_on):
            conn.close()
            flash(f"The restart date can't be before you stopped {name} ({format_day(stopped_on)}).", 'error')
            return redirect('/medications')
        cursor.execute(
            'UPDATE medications SET is_active = 1, started_on = ?, stopped_on = NULL WHERE id = ? AND user_id = ?',
            (day.isoformat(), med_id, session['user_id'])
        )
        message = f'{name} restarted on {format_day(day.isoformat())}.'

    conn.commit()
    conn.close()
    flash(message, 'success')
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


# ---- Allergies (shown on the medications page) ----
@app.route('/add_allergy', methods=['POST'])
def add_allergy():
    if not session.get('user_id'):
        return redirect('/signin')

    values, error = read_allergy_form()
    if error:
        flash(error, 'error')
        return redirect('/medications#allergies')

    conn = get_user_conn()
    cursor = conn.cursor()
    cursor.execute(
        '''INSERT INTO allergies (user_id, allergen, allergy_type, reaction, severity, notes)
           VALUES (?, ?, ?, ?, ?, ?)''',
        (session['user_id'], values['allergen'], values['allergy_type'], values['reaction'],
         values['severity'], values['notes'])
    )
    # Recording an allergy means "no known allergies" no longer applies
    cursor.execute('UPDATE users SET no_known_allergies = 0 WHERE id = ?', (session['user_id'],))
    conn.commit()
    conn.close()
    flash(f"Allergy to {values['allergen']} added.", 'success')
    return redirect('/medications#allergies')


@app.route('/edit_allergy/<int:allergy_id>', methods=['POST'])
def edit_allergy(allergy_id):
    if not session.get('user_id'):
        return redirect('/signin')

    values, error = read_allergy_form()
    if error:
        flash(error, 'error')
        return redirect('/medications#allergies')

    conn = get_user_conn()
    cursor = conn.cursor()
    cursor.execute(
        '''UPDATE allergies SET allergen = ?, allergy_type = ?, reaction = ?, severity = ?, notes = ?
           WHERE id = ? AND user_id = ?''',
        (values['allergen'], values['allergy_type'], values['reaction'], values['severity'],
         values['notes'], allergy_id, session['user_id'])
    )
    conn.commit()
    conn.close()
    flash('Allergy updated.', 'success')
    return redirect('/medications#allergies')


@app.route('/delete_allergy/<int:allergy_id>', methods=['POST'])
def delete_allergy(allergy_id):
    if not session.get('user_id'):
        return redirect('/signin')

    conn = get_user_conn()
    cursor = conn.cursor()
    cursor.execute('DELETE FROM allergies WHERE id = ? AND user_id = ?', (allergy_id, session['user_id']))
    conn.commit()
    conn.close()
    flash('Allergy deleted.', 'success')
    return redirect('/medications#allergies')


@app.route('/no_known_allergies', methods=['POST'])
def set_no_known_allergies():
    if not session.get('user_id'):
        return redirect('/signin')

    conn = get_user_conn()
    cursor = conn.cursor()
    wants_flag = request.form.get('no_known_allergies') == '1'
    if wants_flag and get_allergies(cursor, session['user_id']):
        conn.close()
        flash('Delete your recorded allergies first if you have no known allergies.', 'error')
        return redirect('/medications#allergies')

    cursor.execute('UPDATE users SET no_known_allergies = ? WHERE id = ?',
                   (1 if wants_flag else 0, session['user_id']))
    conn.commit()
    conn.close()
    flash('Saved: no known allergies.' if wants_flag else 'No known allergies removed.', 'success')
    return redirect('/medications#allergies')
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
            'SELECT id, first_name, last_name, email, password, is_verified FROM users WHERE email = ?',
            (email,)
        )
        user = cursor.fetchone()
        conn.close()

        if user and check_password_hash(user[4], password):
            if not user[5]:
                # Right password, but the email address hasn't been confirmed yet
                session['pending_email'] = user[3]
                flash('Please verify your email address before signing in.', 'error')
                return redirect('/check_email')
            session.pop('pending_email', None)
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
        first_name = request.form.get('first_name', '')
        last_name = request.form.get('last_name', '')
        email = request.form.get('email', '').lower().strip()
        password = request.form.get('password', '')
        date_of_birth = parse_date_of_birth(request.form.get('date_of_birth'))
        if not date_of_birth:
            flash('Please enter a valid date of birth.', 'error')
            return redirect('/signup')
        # Validate everything before opening the database, so no connection is left open on an early return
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
        hashed_password = generate_password_hash(password)

        conn = get_user_conn()
        cursor = conn.cursor()

        # Check if email already exists
        cursor.execute('SELECT COUNT(*) FROM users WHERE email = ?', (email,))
        user_exists = cursor.fetchone()[0] > 0

        if user_exists:
            flash('An account with this email already exists.', 'error')
        else:
            cursor.execute(
                'INSERT INTO users (first_name, last_name, email, password, date_of_birth, is_verified) VALUES (?, ?, ?, ?, ?, 0)',
                (first_name.strip(), last_name.strip(), email, hashed_password, date_of_birth)
            )
            user_id = cursor.lastrowid
            # New accounts must confirm their email before they can sign in
            sent = send_verification_email(cursor, user_id, email, first_name.strip())
            conn.commit()
            conn.close()
            session['pending_email'] = email
            if not sent:
                flash("Your account was created, but we couldn't send the verification email. "
                      "Please try resending it.", 'error')
            return redirect('/check_email')
        conn.close()
    return render_template('signup.html', today=date.today().isoformat())


# _______________________ email verification _______________________
@app.route('/check_email')
def check_email():
    """'We've sent you a link' page, with a button to resend it."""
    return render_template('check_email.html', email=session.get('pending_email', ''))


@app.route('/resend_verification', methods=['POST'])
def resend_verification():
    email = request.form.get('email', '').lower().strip() or session.get('pending_email', '')
    if email:
        session['pending_email'] = email
        conn = get_user_conn()
        cursor = conn.cursor()
        cursor.execute(
            'SELECT id, first_name, is_verified, token_expires_at FROM users WHERE email = ?', (email,)
        )
        user = cursor.fetchone()
        # Only unverified accounts get an email; the message is the same either way,
        # so this can't be used to find out who has an account
        if user and not user[2]:
            if sent_too_recently(user[3], VERIFY_LINK_HOURS):
                conn.close()
                flash('An email was just sent. Please wait a minute before asking for another.', 'error')
                return redirect('/check_email')
            send_verification_email(cursor, user[0], email, user[1])
            conn.commit()
        conn.close()
    flash("If that account still needs verifying, we've sent a new link.", 'success')
    return redirect('/check_email')


@app.route('/verify/<token>')
def verify_email(token):
    conn = get_user_conn()
    cursor = conn.cursor()
    cursor.execute(
        'SELECT id, first_name, email, token_expires_at FROM users WHERE verification_token = ? AND is_verified = 0',
        (hash_token(token),)
    )
    user = cursor.fetchone()
    if not user or link_expired(user[3]):
        conn.close()
        flash('That verification link has expired or was already used. You can request a new one below.', 'error')
        return redirect('/check_email')

    cursor.execute(
        'UPDATE users SET is_verified = 1, verification_token = NULL, token_expires_at = NULL WHERE id = ?',
        (user[0],)
    )
    conn.commit()
    conn.close()
    # Confirmed: sign them straight in
    session.pop('pending_email', None)
    session['user_id'] = user[0]
    session['first_name'] = user[1]
    session['email'] = user[2]
    flash('Email verified. Welcome to Spoonie!', 'success')
    return redirect('/')


# _______________________ forgot / reset password _______________________
@app.route('/forgot_password', methods=['GET', 'POST'])
def forgot_password():
    if request.method == 'POST':
        email = request.form.get('email', '').lower().strip()
        if not is_valid_email(email):
            flash('Please enter a valid email address.', 'error')
            return redirect('/forgot_password')

        conn = get_user_conn()
        cursor = conn.cursor()
        cursor.execute('SELECT id, first_name FROM users WHERE email = ?', (email,))
        user = cursor.fetchone()
        if user:
            cursor.execute(
                'SELECT expires_at FROM password_resets WHERE user_id = ? ORDER BY id DESC LIMIT 1', (user[0],)
            )
            last = cursor.fetchone()
            if not (last and sent_too_recently(last[0], RESET_LINK_HOURS)):
                # Only the newest link works
                cursor.execute('UPDATE password_resets SET used = 1 WHERE user_id = ? AND used = 0', (user[0],))
                token, token_hash = new_token()
                expires = (datetime.now() + timedelta(hours=RESET_LINK_HOURS)).isoformat(timespec='seconds')
                cursor.execute(
                    'INSERT INTO password_resets (user_id, token_hash, expires_at) VALUES (?, ?, ?)',
                    (user[0], token_hash, expires)
                )
                conn.commit()
                link = site_link(f'/reset_password/{token}')
                send_email(email, 'Reset your Spoonie password', (
                    f'Hi {user[1]},\n\n'
                    f'Someone (hopefully you) asked to reset your Spoonie password. '
                    f'Open this link to choose a new one:\n\n{link}\n\n'
                    f'The link works for {RESET_LINK_HOURS} hour and can only be used once.\n\n'
                    "If you didn't ask for this, you can ignore this email. Your password won't change.\n\n"
                    '- Spoonie'
                ))
        conn.close()
        # Same message whether or not the account exists
        flash("If there's an account for that email, we've sent a link to reset the password. "
              "Check your inbox (and spam folder).", 'success')
        return redirect('/forgot_password')
    return render_template('forgot_password.html')


def find_reset(cursor, token):
    """The valid, unused reset request for this link, or None."""
    cursor.execute(
        'SELECT id, user_id, expires_at FROM password_resets WHERE token_hash = ? AND used = 0',
        (hash_token(token),)
    )
    row = cursor.fetchone()
    if not row or link_expired(row[2]):
        return None
    return row


@app.route('/reset_password/<token>', methods=['GET', 'POST'])
def reset_password(token):
    conn = get_user_conn()
    cursor = conn.cursor()
    reset = find_reset(cursor, token)
    if not reset:
        conn.close()
        flash('That reset link has expired or was already used. Please request a new one.', 'error')
        return redirect('/forgot_password')

    if request.method == 'POST':
        password = request.form.get('password', '')
        confirm = request.form.get('confirm_password', '')
        error = get_password_error(password)
        if not error and password != confirm:
            error = "The two passwords don't match."
        if error:
            conn.close()
            flash(error, 'error')
            return redirect(url_for('reset_password', token=token))

        cursor.execute('UPDATE users SET password = ? WHERE id = ?',
                       (generate_password_hash(password), reset[1]))
        # Using the emailed link also proves they own the address
        cursor.execute(
            'UPDATE users SET is_verified = 1, verification_token = NULL, token_expires_at = NULL WHERE id = ?',
            (reset[1],)
        )
        cursor.execute('UPDATE password_resets SET used = 1 WHERE user_id = ?', (reset[1],))
        conn.commit()
        conn.close()
        session.clear()
        flash('Your password has been changed. Please sign in with your new password.', 'success')
        return redirect('/signin')

    conn.close()
    return render_template('reset_password.html', token=token)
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
