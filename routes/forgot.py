"""
סעיף 5 - שכחתי סיסמה (אור אביטל).
יוצרים ערך אקראי, מעבירים אותו ב-SHA-1 (לפי דרישת המסמך), שולחים במייל.
במסד נשמר רק SHA-256 של הטוקן - לא הטוקן עצמו.
"""
import hashlib
import os
import re
from datetime import datetime, timedelta

from flask import Blueprint, flash, redirect, render_template, request, session, url_for

from db import get_db
from mailer import send_mail
from policy_config import get_policy
from security import check_csrf, csrf_token

bp = Blueprint("forgot", __name__)

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MAX_VERIFY_ATTEMPTS = 5


def _sha256(value):
    return hashlib.sha256(value.encode()).hexdigest()


@bp.route("/forgot", methods=["GET", "POST"])
def forgot():
    if request.method == "POST":
        check_csrf()
        identifier = request.form.get("identifier", "").strip()
        policy = get_policy()
        db = get_db()

        # מחפשים לפי שם משתמש או מייל
        field = "email" if EMAIL_RE.match(identifier.lower()) else "username"
        value = identifier.lower() if field == "email" else identifier
        with db.cursor() as cur:
            cur.execute(f"SELECT id, email FROM users WHERE {field}=%s", (value,))
            user = cur.fetchone()

        if user:
            # הערך האקראי מוגדר באמצעות SHA-1, כפי שהמסמך דורש
            raw = os.urandom(32)
            token = hashlib.sha1(raw).hexdigest()
            token_hash = _sha256(token)   # רק זה נשמר במסד
            expires = datetime.now() + timedelta(minutes=policy["reset_token_minutes"])
            with db.cursor() as cur:
                # טוקן חדש מבטל טוקנים פתוחים קודמים של אותו משתמש
                cur.execute(
                    "UPDATE reset_tokens SET used=1 WHERE user_id=%s AND used=0",
                    (user["id"],),
                )
                cur.execute(
                    "INSERT INTO reset_tokens (user_id, token_hash, expires_at) VALUES (%s,%s,%s)",
                    (user["id"], token_hash, expires),
                )
            db.commit()
            send_mail(
                user["email"],
                "קוד איפוס סיסמה - Comunication_LTD",
                f"קוד האיפוס שלך: {token}\n\n"
                f"הקוד תקף ל-{policy['reset_token_minutes']} דקות וניתן לשימוש פעם אחת.",
            )

        # אותה תגובה בדיוק בין אם המשתמש קיים ובין אם לא - לא מדליפים מי רשום
        flash("אם הפרטים נמצאים במערכת, נשלח קוד איפוס למייל.", "info")
        return redirect(url_for("forgot.verify"))

    return render_template("forgot.html", active="login", csrf_token=csrf_token())


@bp.route("/forgot/verify", methods=["GET", "POST"])
def verify():
    if request.method == "POST":
        check_csrf()
        token = request.form.get("token", "").strip()

        # הגבלת נסיונות הזנה - מונע ניחוש טוקנים
        tries = session.get("reset_tries", 0) + 1
        session["reset_tries"] = tries
        if tries > MAX_VERIFY_ATTEMPTS:
            flash("יותר מדי נסיונות. בקשו קוד חדש.", "error")
            return redirect(url_for("forgot.forgot"))

        token_hash = _sha256(token)
        db = get_db()
        with db.cursor() as cur:
            cur.execute(
                "SELECT id, user_id, expires_at, used FROM reset_tokens WHERE token_hash=%s",
                (token_hash,),
            )
            row = cur.fetchone()

        # קיים, לא נוצל, לא פג
        if not row or row["used"] or datetime.now() >= row["expires_at"]:
            flash("הקוד שגוי, נוצל או שפג תוקפו.", "error")
            return render_template("verify.html", active="login", csrf_token=csrf_token())

        # מסמנים כמנוצל, ופותחים את מסך שינוי הסיסמה במצב איפוס (המסך של אדיר)
        with db.cursor() as cur:
            cur.execute("UPDATE reset_tokens SET used=1 WHERE id=%s", (row["id"],))
        db.commit()
        session.pop("reset_tries", None)
        session["reset_user_id"] = row["user_id"]   # נקרא במסך שינוי הסיסמה
        flash("הקוד אומת. בחרו סיסמה חדשה.", "success")
        return redirect(url_for("change_password.change_password"))

    return render_template("verify.html", active="login", csrf_token=csrf_token())
