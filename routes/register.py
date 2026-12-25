"""
סעיף 1 - מסך הרשמה (רוני).
כאן נוצר המשתמש, וכאן נשמרת הסיסמה עם HMAC + Salt + היסטוריה.
"""
import re

from flask import Blueprint, flash, redirect, render_template, request, session, url_for

from db import get_db
from password_utils import generate_salt, hash_password, validate_password
from policy_config import get_policy
from security import check_csrf, csrf_token

bp = Blueprint("register", __name__)

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.]{3,50}$")


def _policy_lines():
    p = get_policy()
    parts = [f"לפחות {p['min_length']} תווים"]
    if p["require_upper"]: parts.append("אות גדולה")
    if p["require_lower"]: parts.append("אות קטנה")
    if p["require_digit"]: parts.append("ספרה")
    if p["require_special"]: parts.append("תו מיוחד")
    parts.append("לא מילה נפוצה")
    return parts


@bp.route("/register", methods=["GET", "POST"])
def register():
    if session.get("user_id"):
        return redirect(url_for("system.system"))

    errors = []
    form = {"username": "", "email": ""}

    if request.method == "POST":
        check_csrf()
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")
        form = {"username": username, "email": email}

        # ולידציה של השדות
        if not USERNAME_RE.match(username):
            errors.append("שם משתמש חייב להיות 3-50 תווים באנגלית, ספרות, נקודה או קו תחתון")
        if not EMAIL_RE.match(email) or len(email) > 255:
            errors.append("כתובת מייל לא תקינה")
        if password != confirm:
            errors.append("הסיסמה ואימות הסיסמה לא זהים")

        # ולידציית סיסמה לפי הקונפיגורציה + מילון + שם המשתמש
        errors.extend(validate_password(password, username=username))

        # בדיקת תפיסה מוקדמת (הודעה ידידותית). ה-UNIQUE במסד הוא ההגנה האמיתית
        if not errors:
            db = get_db()
            with db.cursor() as cur:
                cur.execute(
                    "SELECT username, email FROM users WHERE username=%s OR email=%s",
                    (username, email),
                )
                existing = cur.fetchone()
            if existing:
                if existing["username"] == username:
                    errors.append("שם המשתמש כבר תפוס")
                else:
                    errors.append("כתובת המייל כבר רשומה")

        if not errors:
            salt = generate_salt()
            pw_hash = hash_password(password, salt)
            db = get_db()
            try:
                with db.cursor() as cur:
                    cur.execute(
                        "INSERT INTO users (username, email, password_hash, salt) "
                        "VALUES (%s, %s, %s, %s)",
                        (username, email, pw_hash, salt),
                    )
                    user_id = cur.lastrowid
                    cur.execute(
                        "INSERT INTO password_history (user_id, password_hash, salt) "
                        "VALUES (%s, %s, %s)",
                        (user_id, pw_hash, salt),
                    )
                db.commit()
            except Exception:
                db.rollback()
                # מקרה קצה: שתי הרשמות באותה שנייה - ה-UNIQUE של המסד עצר את השנייה
                errors.append("שם המשתמש או המייל נתפסו הרגע. נסו שם אחר.")
            else:
                flash("ההרשמה הושלמה. אפשר להתחבר.", "success")
                return redirect(url_for("login.login"))

    return render_template(
        "register.html", active="register", errors=errors, form=form,
        policy_lines=_policy_lines(), csrf_token=csrf_token(),
    )
