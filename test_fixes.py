
# test_fixes.py - Proves each flaw is closed
# Run: pip install pytest  ->  pytest test_fixes.py -v
import os, re
os.environ['SECRET_KEY'] = 'test-secret-for-ci-only'
import pytest
from app_fixed import app, init_db, get_db
import sqlite3

@pytest.fixture
def client():
    if os.path.exists('notes.db'): os.remove('notes.db')
    app.config['TESTING'] = True
    app.config['WTF_CSRF_ENABLED'] = False
    with app.test_client() as c:
        with app.app_context():
            init_db()
            # Create two users
            from werkzeug.security import generate_password_hash
            db = get_db()
            db.execute("INSERT INTO users (username, password_hash) VALUES (?,?)", ("alice", generate_password_hash("alice123")))
            db.execute("INSERT INTO users (username, password_hash) VALUES (?,?)", ("bob", generate_password_hash("bob123")))
            db.execute("INSERT INTO notes (user_id, title, content) VALUES (1, 'Alice Secret', 'alice-private')")
            db.execute("INSERT INTO notes (user_id, title, content) VALUES (2, 'Bob Secret', 'bob-private')")
            db.commit()
        yield c
    if os.path.exists('notes.db'): os.remove('notes.db')

def get_csrf(c, path):
    html = c.get(path).data.decode()
    m = re.search(r'name="csrf_token" value="([^"]+)"', html)
    return m.group(1) if m else ""

def login(c, user, pw):
    tok = get_csrf(c, '/login')
    return c.post('/login', data={'username':user,'password':pw,'csrf_token':tok}, follow_redirects=True)

def test_1_sql_injection_blocked(client):
    # Classic payload should NOT log in, should return generic error
    tok = get_csrf(client, '/login')
    r = client.post('/login', data={'username':"' OR '1'='1",'password':"' OR '1'='1",'csrf_token':tok})
    assert b'Invalid username or password' in r.data
    assert b'Alice Secret' not in r.data

def test_2_stored_xss_escaped(client):
    login(client, 'alice', 'alice123')
    tok = get_csrf(client, '/dashboard')
    client.post('/note/create', data={'title':'XSS','content':'<script>alert(1)</script>','csrf_token':tok})
    r = client.get('/note/3')
    # Script tag must be escaped, not executed
    assert b'<script>alert(1)</script>' not in r.data
    assert b'&lt;script&gt;' in r.data

def test_3_idor_blocked(client):
    login(client, 'alice', 'alice123')
    # Alice (id 1) tries to open Bob's note (id 2)
    r = client.get('/note/2')
    assert r.status_code == 403

def test_4_passwords_are_hashed(client):
    with app.app_context():
        db = get_db()
        row = db.execute("SELECT password_hash FROM users WHERE username='alice'").fetchone()
        assert row['password_hash'] != 'alice123'
        assert row['password_hash'].startswith('scrypt:') or 'pbkdf2' in row['password_hash']

def test_5_csrf_blocked(client):
    login(client, 'alice', 'alice123')
    # POST without token must be rejected
    r = client.post('/note/create', data={'title':'NoToken','content':'x'})
    assert r.status_code == 403
    # POST with wrong token also rejected
    r2 = client.post('/note/create', data={'title':'Bad','content':'x','csrf_token':'wrong'})
    assert r2.status_code == 403

def test_6_secure_config(client):
    assert app.config['SECRET_KEY'] != '12345'
    assert app.config['DEBUG'] == False
    assert app.config['SESSION_COOKIE_HTTPONLY'] == True
    assert app.config['SESSION_COOKIE_SAMESITE'] == 'Lax'
