"""
סעיף 4 - מסך המערכת והוספת לקוח (ולאד).
בגרסה המאובטחת: Stored Procedure להכנסה, פרמטרים בשליפה, ו-autoescape בתצוגה (מונע Stored XSS).
"""
import re

from flask import Blueprint, flash, redirect, render_template, request, url_for

from db import get_db
from security import check_csrf, csrf_token, login_required

bp = Blueprint("system", __name__)

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
PHONE_RE = re.compile(r"^0\d{1,2}-?\d{7}$")
NAME_RE = re.compile(r"^[A-Za-z\u0590-\u05FF ''-]{1,60}$")  # אותיות עברית/אנגלית, רווח, מקף


def _load_options():
    with get_db().cursor() as cur:
        cur.execute("SELECT id, name, speed_mbps FROM packages ORDER BY speed_mbps")
        packages = cur.fetchall()
        cur.execute("SELECT id, name FROM sectors ORDER BY name")
        sectors = cur.fetchall()
    return packages, sectors


@bp.route("/system", methods=["GET", "POST"])
@login_required
def system():
    packages, sectors = _load_options()
    valid_packages = {p["id"] for p in packages}
    valid_sectors = {s["id"] for s in sectors}
    errors = []
    new_customer_name = None

    if request.method == "POST":
        check_csrf()
        first = request.form.get("first_name", "").strip()
        last = request.form.get("last_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        phone = request.form.get("phone", "").strip()
        package_id = request.form.get("package_id", "")
        sector_id = request.form.get("sector_id", "")

        if not NAME_RE.match(first): errors.append("שם פרטי לא תקין")
        if not NAME_RE.match(last): errors.append("שם משפחה לא תקין")
        if not EMAIL_RE.match(email) or len(email) > 255: errors.append("מייל לא תקין")
        if not PHONE_RE.match(phone): errors.append("מספר טלפון לא תקין (למשל 0521234567)")
        # חבילה וסקטור חייבים להיות מתוך הרשימה המותרת בלבד
        try:
            package_id = int(package_id); sector_id = int(sector_id)
        except ValueError:
            errors.append("יש לבחור חבילה וסקטור")
            package_id = sector_id = None
        else:
            if package_id not in valid_packages: errors.append("חבילת גלישה לא חוקית")
            if sector_id not in valid_sectors: errors.append("סקטור לא חוקי")

        if not errors:
            db = get_db()
            try:
                with db.cursor() as cur:
                    # Stored Procedure - הערכים כפרמטרים, בלי שרשור טקסט
                    cur.callproc(
                        "sp_add_customer",
                        (first, last, email, phone, package_id, sector_id, None),
                    )
                db.commit()
            except Exception:
                db.rollback()
                errors.append("הוספת הלקוח נכשלה. נסו שוב.")
            else:
                new_customer_name = f"{first} {last}"
                flash(f"הלקוח {new_customer_name} נוסף בהצלחה", "success")

    # שליפת הלקוחות - פרמטרים, והשמות יוצגו עם autoescape של Jinja (לא |safe)
    with get_db().cursor() as cur:
        cur.execute(
            "SELECT c.first_name, c.last_name, c.email, c.phone, "
            "p.name AS package, s.name AS sector "
            "FROM customers c "
            "JOIN packages p ON p.id=c.package_id "
            "JOIN sectors s ON s.id=c.sector_id "
            "ORDER BY c.id DESC LIMIT 50"
        )
        customers = cur.fetchall()

    return render_template(
        "system.html", active="system", errors=errors, customers=customers,
        packages=packages, sectors=sectors, new_customer_name=new_customer_name,
        csrf_token=csrf_token(),
    )
