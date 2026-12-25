"""
סעיף 1 - מסך הרשמה (רוני).  [[ גרסה פגיעה ]]
בדיקת "האם שם המשתמש קיים" נבנית בשרשור מחרוזות -> SQL Injection.
כל שאר הלוגיקה (HMAC, salt, היסטוריה, מדיניות) זהה לגרסה המאובטחת.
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

        if not EMAIL_RE.match(email) or len(email) > 255:
            errors.append("כתובת מייל לא תקינה")
        if password != confirm:
            errors.append("הסיסמה ואימות הסיסמה לא זהים")
        errors.extend(validate_password(password, username=username))

        # ========== הפרצה: SQLi ==========
        # בדיקת "האם שם המשתמש תפוס" נבנית בשרשור מחרוזות.
        # payload לדמו: ' OR '1'='1   -> השאילתה חוזרת עם שורה, המערכת טוענת שכל שם תפוס.
        if not errors:
            db = get_db()
            query = f"SELECT * FROM users WHERE username='{username}'"
            with db.cursor() as cur:
                cur.execute(query)
                existing = cur.fetchone()
            if existing:
                errors.append("שם המשתמש כבר תפוס")
        # =================================

        if not errors:
            salt = generate_salt()
            pw_hash = hash_password(password, salt)
            db = get_db()
            try:
                with db.cursor() as cur:
                    cur.execute(
                        "INSERT INTO users (username, email, password_hash, salt) VALUES (%s,%s,%s,%s)",
                        (username, email, pw_hash, salt),
                    )
                    user_id = cur.lastrowid
                    cur.execute(
                        "INSERT INTO password_history (user_id, password_hash, salt) VALUES (%s,%s,%s)",
                        (user_id, pw_hash, salt),
                    )
                db.commit()
            except Exception:
                db.rollback()
                errors.append("ההרשמה נכשלה. נסו שם אחר.")
            else:
                flash("ההרשמה הושלמה. אפשר להתחבר.", "success")
                return redirect(url_for("login.login"))

    return render_template(
        "register.html", active="register", errors=errors, form=form,
        policy_lines=_policy_lines(), csrf_token=csrf_token(),
    )
