"""
סעיף 3 - מסך התחברות ונעילה (אדר).  [[ גרסה פגיעה ]]
השאילתה בודקת שם משתמש + hash סיסמה בשרשור מחרוזות -> SQL Injection.
payload לדמו: בשם המשתמש  admin' --    (ה- -- הופך את בדיקת הסיסמה להערה).
"""
from datetime import datetime, timedelta

from flask import Blueprint, flash, redirect, render_template, request, session, url_for

from db import get_db
from password_utils import hash_password
from policy_config import get_policy
from security import check_csrf, csrf_token, start_session

bp = Blueprint("login", __name__)


@bp.route("/login", methods=["GET", "POST"])
def login():
    if session.get("user_id"):
        return redirect(url_for("system.system"))

    if request.method == "POST":
        check_csrf()
        # שימו לב: אין strip. קוד פגיע לרוב לא מנקה קלט, ו-admin' --  צריך את הרווח שבסוף
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        db = get_db()

        # ========== הפרצה: SQLi ==========
        # שם המשתמש וה-hash משורשרים ישירות לשאילתה.
        # עם admin' --  בשם המשתמש, בדיקת הסיסמה הופכת להערה וההתחברות עוברת בלי סיסמה.
        pw_hash = hash_password(password, "00" * 16)  # salt דמה - לא באמת בודקים נכון כאן
        query = (
            f"SELECT * FROM users WHERE username='{username}' "
            f"AND password_hash='{pw_hash}'"
        )
        with db.cursor() as cur:
            cur.execute(query)
            user = cur.fetchone()
        # =================================

        if user:
            start_session(user)
            flash(f"ברוך הבא, {user['username']}", "success")
            return redirect(url_for("system.system"))

        flash("שם משתמש או סיסמה שגויים", "error")

    return render_template("login.html", active="login", csrf_token=csrf_token())


@bp.route("/logout")
def logout():
    session.clear()
    flash("התנתקת מהמערכת.", "info")
    return redirect(url_for("login.login"))
