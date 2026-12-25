"""
סעיף 3 - מסך התחברות ונעילה (אדר).
בגרסה המאובטחת: שליפת המשתמש בפרמטר, ובדיקת הסיסמה בקוד עם verify_password.
"""
from datetime import datetime, timedelta

from flask import Blueprint, flash, redirect, render_template, request, session, url_for

from db import get_db
from password_utils import verify_password
from policy_config import get_policy
from security import check_csrf, csrf_token, start_session

bp = Blueprint("login", __name__)


@bp.route("/login", methods=["GET", "POST"])
def login():
    if session.get("user_id"):
        return redirect(url_for("system.system"))

    if request.method == "POST":
        check_csrf()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        policy = get_policy()
        db = get_db()

        # מאובטח: שם המשתמש נכנס כפרמטר, לא כטקסט בתוך השאילתה
        with db.cursor() as cur:
            cur.execute("SELECT * FROM users WHERE username=%s", (username,))
            user = cur.fetchone()

        # המסמך דורש הודעה אם המשתמש לא קיים
        if not user:
            flash("שם המשתמש לא קיים במערכת", "error")
            return render_template("login.html", active="login", csrf_token=csrf_token())

        # אם ננעל - בודקים אם חלף זמן הנעילה
        if user["is_locked"]:
            if user["locked_until"] and datetime.now() >= user["locked_until"]:
                with db.cursor() as cur:
                    cur.execute(
                        "UPDATE users SET is_locked=0, failed_attempts=0, locked_until=NULL WHERE id=%s",
                        (user["id"],),
                    )
                db.commit()
                user["is_locked"] = 0
                user["failed_attempts"] = 0
            else:
                flash("החשבון נעול עקב ריבוי נסיונות. פנו למנהל או אפסו סיסמה.", "error")
                return render_template("login.html", active="login", csrf_token=csrf_token())

        # בדיקת הסיסמה - גם משתמש נעול שחסם, לא היה מגיע לפה
        if verify_password(password, user["salt"], user["password_hash"]):
            with db.cursor() as cur:
                cur.execute(
                    "UPDATE users SET failed_attempts=0, locked_until=NULL WHERE id=%s",
                    (user["id"],),
                )
            db.commit()
            start_session(user)   # מחליף session כדי למנוע Session Fixation
            flash(f"ברוך הבא, {user['username']}", "success")
            return redirect(url_for("system.system"))

        # סיסמה שגויה - מעלים מונה, ונועלים כשמגיעים למקסימום
        attempts = user["failed_attempts"] + 1
        if attempts >= policy["max_login_attempts"]:
            locked_until = None
            if policy["lockout_minutes"] > 0:
                locked_until = datetime.now() + timedelta(minutes=policy["lockout_minutes"])
            with db.cursor() as cur:
                cur.execute(
                    "UPDATE users SET failed_attempts=%s, is_locked=1, locked_until=%s WHERE id=%s",
                    (attempts, locked_until, user["id"]),
                )
            db.commit()
            flash("החשבון ננעל עקב ריבוי נסיונות כושלים.", "error")
        else:
            with db.cursor() as cur:
                cur.execute("UPDATE users SET failed_attempts=%s WHERE id=%s", (attempts, user["id"]))
            db.commit()
            left = policy["max_login_attempts"] - attempts
            flash(f"סיסמה שגויה. נותרו {left} נסיונות.", "error")

    return render_template("login.html", active="login", csrf_token=csrf_token())


@bp.route("/logout")
def logout():
    session.clear()
    flash("התנתקת מהמערכת.", "info")
    return redirect(url_for("login.login"))
