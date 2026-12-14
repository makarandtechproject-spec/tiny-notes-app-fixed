# Tiny Notes App - Task 03 - Fixed Version

**Author:** Makarand More - TYBCA OJT - UpstartIntern Cybersecurity Task 03  
**Stack:** Python, Flask, SQLite

### What was fixed (6 flaws)
1. SQL Injection -> Parameterised queries
2. Stored XSS -> Jinja autoescape, no |safe
3. IDOR / Broken Access Control -> Ownership check (403 if not owner)
4. Plaintext Passwords -> Werkzeug password hashing (scrypt/pbkdf2)
5. CSRF -> Token on every POST form
6. Hardcoded Secret + Insecure Cookies + Debug ON -> Env secret, HttpOnly + SameSite=Lax, Debug OFF

### How to run
```
pip install -r requirements.txt
python app_fixed.py
# Open http://127.0.0.1:5000
# Register -> Login -> Create note
```

### How to run tests (proof)
```
pip install pytest
pytest test_fixes.py -v
# Expected: 6 passed
```

### Repo structure
- app_fixed.py - Fixed app (use this)
- app_vulnerable.py - BEFORE code reference only, DO NOT deploy
- test_fixes.py - 6 tests proving flaws closed
- requirements.txt
- Task03_Report.pdf - Full before/after write-up

> All flaws were fixed in a local lab only. No real site was tested.
