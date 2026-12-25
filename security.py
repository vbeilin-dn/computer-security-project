"""דברים משותפים: הגנת CSRF, בדיקת התחברות, כותרות אבטחה."""
import hmac
import secrets
from functools import wraps

from flask import abort, flash, redirect, request, session, url_for

from db import get_db


# ---------- CSRF ----------
# כל טופס מקבל טוקן אקראי שנשמר ב-session. אתר אחר לא יודע אותו,
# ולכן לא יכול לשלוח טופס בשם המשתמש.
def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(32)
    return session["_csrf"]


def check_csrf():
    if request.method == "POST":
        sent = request.form.get("_csrf", "")
        real = session.get("_csrf", "")
        if not real or not hmac.compare_digest(sent, real):
            abort(400, "הטופס פג תוקף. רעננו את הדף ונסו שוב.")


# ---------- התחברות ----------
def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        user_id = session.get("user_id")
        if not user_id:
            flash("יש להתחבר קודם", "error")
            return redirect(url_for("login.login"))
        # בודקים כל פעם שהמשתמש עדיין קיים ולא ננעל בינתיים
        with get_db().cursor() as cur:
            cur.execute("SELECT id, username, is_locked FROM users WHERE id=%s", (user_id,))
            user = cur.fetchone()
        if not user or user["is_locked"]:
            session.clear()
            flash("החשבון לא זמין. התחברו מחדש.", "error")
            return redirect(url_for("login.login"))
        return view(*args, **kwargs)
    return wrapper


def start_session(user):
    # מנקים session ישן לפני שמתחברים (מונע Session Fixation)
    session.clear()
    session.permanent = True
    session["user_id"] = user["id"]
    session["username"] = user["username"]


# ---------- כותרות אבטחה ----------
def add_security_headers(response):
    # CSP: מותר להריץ רק סקריפטים מהשרת שלנו - גם אם XSS יחמוק, הדפדפן יחסום אותו
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; frame-ancestors 'none'; form-action 'self'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    return response
