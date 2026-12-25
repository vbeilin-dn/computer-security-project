"""
סעיף 2 - שינוי סיסמה (אדיר).
שני מצבים: משתמש מחובר שמחליף סיסמה, או מצב איפוס אחרי "שכחתי סיסמה".
בודקים היסטוריה של 3 הסיסמאות האחרונות.
"""
from flask import Blueprint, flash, redirect, render_template, request, session, url_for

from db import get_db
from password_utils import (generate_salt, hash_password, matches_history,
                            validate_password, verify_password)
from policy_config import get_policy
from security import check_csrf, csrf_token

bp = Blueprint("change_password", __name__)


@bp.route("/change-password", methods=["GET", "POST"])
def change_password():
    # מצב איפוס: הגיעו מ"שכחתי סיסמה" עם טוקן שאומת
    reset_user_id = session.get("reset_user_id")
    logged_in_id = session.get("user_id")
    reset_mode = reset_user_id is not None and not logged_in_id

    if not logged_in_id and not reset_mode:
        flash("יש להתחבר כדי לשנות סיסמה", "error")
        return redirect(url_for("login.login"))

    user_id = logged_in_id or reset_user_id
    errors = []

    if request.method == "POST":
        check_csrf()
        current = request.form.get("current", "")
        new_password = request.form.get("new_password", "")
        confirm = request.form.get("confirm", "")
        policy = get_policy()
        db = get_db()

        with db.cursor() as cur:
            cur.execute("SELECT * FROM users WHERE id=%s", (user_id,))
            user = cur.fetchone()
        if not user:
            session.clear()
            flash("המשתמש לא נמצא", "error")
            return redirect(url_for("login.login"))

        # במצב רגיל בודקים את הסיסמה הנוכחית. במצב איפוס מדלגים על זה
        if not reset_mode:
            if not verify_password(current, user["salt"], user["password_hash"]):
                errors.append("הסיסמה הנוכחית שגויה")

        if new_password != confirm:
            errors.append("הסיסמה החדשה ואימות הסיסמה לא זהים")
        errors.extend(validate_password(new_password, username=user["username"]))

        # היסטוריה: שולפים את N הסיסמאות האחרונות ובודקים שאין התאמה
        if not errors:
            n = policy["history"]
            with db.cursor() as cur:
                cur.execute(
                    "SELECT password_hash, salt FROM password_history "
                    "WHERE user_id=%s ORDER BY created_at DESC LIMIT %s",
                    (user_id, n),
                )
                history = cur.fetchall()
            # גם הסיסמה הנוכחית נחשבת - אסור לבחור אותה שוב
            if verify_password(new_password, user["salt"], user["password_hash"]) \
                    or matches_history(new_password, history):
                errors.append(f"אסור להשתמש באחת מ-{n} הסיסמאות האחרונות")

        if not errors:
            salt = generate_salt()
            pw_hash = hash_password(new_password, salt)
            with db.cursor() as cur:
                cur.execute(
                    "UPDATE users SET password_hash=%s, salt=%s WHERE id=%s",
                    (pw_hash, salt, user_id),
                )
                cur.execute(
                    "INSERT INTO password_history (user_id, password_hash, salt) VALUES (%s,%s,%s)",
                    (user_id, pw_hash, salt),
                )
                # שומרים רק את N האחרונות בהיסטוריה
                cur.execute(
                    "DELETE FROM password_history WHERE user_id=%s AND id NOT IN "
                    "(SELECT id FROM (SELECT id FROM password_history WHERE user_id=%s "
                    "ORDER BY created_at DESC LIMIT %s) AS keep)",
                    (user_id, user_id, policy["history"] + 1),
                )
                # אחרי החלפת סיסמה - מבטלים כל טוקן איפוס פתוח
                cur.execute("UPDATE reset_tokens SET used=1 WHERE user_id=%s AND used=0", (user_id,))
            db.commit()

            session.pop("reset_user_id", None)
            if reset_mode:
                flash("הסיסמה עודכנה. אפשר להתחבר.", "success")
                return redirect(url_for("login.login"))
            flash("הסיסמה עודכנה בהצלחה.", "success")
            return redirect(url_for("system.system"))

    return render_template(
        "change_password.html", active="change", errors=errors,
        reset_mode=reset_mode, csrf_token=csrf_token(),
    )
