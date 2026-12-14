
# Tiny Notes App - FIXED VERSION
# Task 03 - Makarand More - TYBCA OJT - UpstartIntern Cybersecurity
# Run: pip install -r requirements.txt  ->  python app_fixed.py
# Open: http://127.0.0.1:5000
import os, sqlite3, secrets
from flask import Flask, request, session, redirect, url_for, render_template_string, g, abort
from werkzeug.security import generate_password_hash, check_password_hash
from markupsafe import escape

app = Flask(__name__)
# FIX 6: Secret from env, not hardcoded. Debug OFF. Secure cookies.
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', secrets.token_hex(32))
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_SECURE'] = False  # Set True on HTTPS in production
app.config['DEBUG'] = False

DATABASE = 'notes.db'

def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(e=None):
    db = g.pop('db', None)
    if db: db.close()

def init_db():
    db = get_db()
    db.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT)")
    db.execute("CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, user_id INTEGER, title TEXT, content TEXT)")
    db.commit()

def csrf_token():
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(16)
    return session['csrf_token']

def check_csrf():
    # FIX 5: Validate CSRF token on every POST
    token = request.form.get('csrf_token', '')
    if not token or token != session.get('csrf_token'):
        abort(403, "CSRF token missing or invalid")

BASE = """
<!doctype html><html><body style="font-family:Arial;max-width:650px;margin:30px auto">
<h2>Tiny Notes App (Fixed)</h2>
{% if session.get('username') %} Logged in as <b>{{ session['username'] }}</b> | <a href="/logout">Logout</a><hr>{% endif %}
{{ body|safe }}
</body></html>
"""

@app.route('/')
def index():
    if 'user_id' in session: return redirect('/dashboard')
    return render_template_string(BASE, body='<a href="/login">Login</a> | <a href="/register">Register</a>')

@app.route('/register', methods=['GET','POST'])
def register():
    if request.method == 'POST':
        check_csrf()
        u = request.form['username']; p = request.form['password']
        db = get_db()
        # FIX 1: Parameterised query (no string concatenation)
        # FIX 4: Hash password, never store plain text
        try:
            db.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)", (u, generate_password_hash(p)))
            db.commit()
        except sqlite3.IntegrityError:
            return "Username already exists"
        return redirect('/login')
    return render_template_string(BASE, body=f'<form method="post"><input type="hidden" name="csrf_token" value="{csrf_token()}">Username: <input name="username"><br>Password: <input type="password" name="password"><br><button>Register</button></form>')

@app.route('/login', methods=['GET','POST'])
def login():
    if request.method == 'POST':
        check_csrf()
        u = request.form['username']; p = request.form['password']
        db = get_db()
        # FIX 1: Parameterised query
        user = db.execute("SELECT * FROM users WHERE username = ?", (u,)).fetchone()
        # FIX 4: Verify hash
        if user and check_password_hash(user['password_hash'], p):
            session['user_id'] = user['id']; session['username'] = user['username']
            return redirect('/dashboard')
        return "Invalid username or password"  # Generic message - no enumeration
    return render_template_string(BASE, body=f'<form method="post"><input type="hidden" name="csrf_token" value="{csrf_token()}">Username: <input name="username"><br>Password: <input type="password" name="password"><br><button>Login</button></form>')

@app.route('/logout')
def logout():
    session.clear(); return redirect('/')

@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session: return redirect('/login')
    db = get_db()
    # FIX 1 + FIX 3: Only own notes, parameterised
    notes = db.execute("SELECT * FROM notes WHERE user_id = ?", (session['user_id'],)).fetchall()
    rows = "".join([f"<li><a href='/note/{n['id']}'>{escape(n['title'])}</a> - <a href='/note/delete/{n['id']}'>Delete</a></li>" for n in notes])
    # FIX 2: Jinja autoescape - title is escaped via {{ }} in template below, not safe-filter
    body = f"""
    <form action="/search" method="get">Search: <input name="q"><button>Search</button></form>
    <h3>My Notes</h3><ul>{rows}</ul>
    <h3>New Note</h3>
    <form method="post" action="/note/create"><input type="hidden" name="csrf_token" value="{csrf_token()}">
    Title: <input name="title"><br>Content: <textarea name="content"></textarea><br><button>Save</button></form>
    """
    return render_template_string(BASE, body=body)

@app.route('/note/create', methods=['POST'])
def create_note():
    if 'user_id' not in session: return redirect('/login')
    check_csrf()
    db = get_db()
    # FIX 1: Parameterised
    db.execute("INSERT INTO notes (user_id, title, content) VALUES (?, ?, ?)", (session['user_id'], request.form['title'], request.form['content']))
    db.commit(); return redirect('/dashboard')

@app.route('/note/<int:note_id>')
def view_note(note_id):
    if 'user_id' not in session: return redirect('/login')
    db = get_db()
    note = db.execute("SELECT * FROM notes WHERE id = ?", (note_id,)).fetchone()
    if not note: abort(404)
    # FIX 3: IDOR - Check ownership, else 403
    if note['user_id'] != session['user_id']:
        abort(403, "You cannot view another user's note")
    # FIX 2: Never mark user data as safe. Escape explicitly - <script> becomes text.
    safe_title = escape(note['title'])
    safe_content = escape(note['content'])
    body = f"<h3>{safe_title}</h3><p>{safe_content}</p><a href='/dashboard'>Back</a>"
    return render_template_string(BASE, body=body)

@app.route('/search')
def search():
    if 'user_id' not in session: return redirect('/login')
    q = request.args.get('q','')
    db = get_db()
    # FIX 1: Parameterised LIKE - user input is data, not SQL
    notes = db.execute("SELECT * FROM notes WHERE user_id = ? AND title LIKE ?", (session['user_id'], f"%{q}%")).fetchall()
    rows = "".join([f"<li>{escape(n['title'])}</li>" for n in notes])
    body = f"<h3>Results for: {escape(q)}</h3><ul>{rows}</ul><a href='/dashboard'>Back</a>"
    return render_template_string(BASE, body=body)

@app.route('/note/delete/<int:note_id>')
def delete_note(note_id):
    if 'user_id' not in session: return redirect('/login')
    db = get_db()
    note = db.execute("SELECT * FROM notes WHERE id = ?", (note_id,)).fetchone()
    if note and note['user_id'] != session['user_id']:
        abort(403)  # FIX 3: Cannot delete others
    db.execute("DELETE FROM notes WHERE id = ? AND user_id = ?", (note_id, session['user_id']))
    db.commit(); return redirect('/dashboard')

if __name__ == '__main__':
    with app.app_context():
        init_db()
    app.run(host='127.0.0.1', port=5000)
