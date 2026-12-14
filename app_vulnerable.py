
# Tiny Notes App - VULNERABLE VERSION (FOR REFERENCE ONLY - DO NOT DEPLOY)
# This file shows the BEFORE code. See app_fixed.py for AFTER code.
# Flaw 1: SQL Injection - f"SELECT * FROM users WHERE username='{u}' AND password='{p}'"
# Flaw 2: Stored XSS - render_template_string("{{ content|safe }}")  -> script runs
# Flaw 3: IDOR - /note/<id> returns any note without checking user_id
# Flaw 4: Plaintext passwords - db.execute("INSERT ... VALUES (?, ?)", (u, p))
# Flaw 5: No CSRF - forms have no token, POST accepted from any site
# Flaw 6: SECRET_KEY = "12345", DEBUG=True, cookies without HttpOnly/SameSite
# All above are FIXED in app_fixed.py
