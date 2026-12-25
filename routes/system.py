"""
סעיף 4 - מסך המערכת והוספת לקוח (ולאד).  [[ גרסה פגיעה ]]
שתי פרצות נפרדות:
  1) Stored XSS - שם הלקוח מוצג כ-HTML גולמי (|safe). ה-INSERT תקין כדי שה-<script>
     יישמר שלם, והפרצה היא בתצוגה: הסקריפט רץ אצל כל מי שפותח את הרשימה.
  2) SQLi - "הצגת הלקוח החדש" נעשית בשאילתת SELECT משורשרת לפי השם -> UNION על users.
"""
from flask import Blueprint, flash, render_template, request

from db import get_db
from security import check_csrf, csrf_token, login_required

bp = Blueprint("system", __name__)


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
    errors = []
    highlight_rows = None   # תוצאת "הצגת הלקוח החדש" - כאן ה-UNION מופיע

    if request.method == "POST":
        check_csrf()
        # קוד פגיע לא מנקה קלט. בלי strip כדי שה-payload של UNION עם -- בסוף יעבוד
        first = request.form.get("first_name", "")
        last = request.form.get("last_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        phone = request.form.get("phone", "").strip()
        package_id = request.form.get("package_id", "1")
        sector_id = request.form.get("sector_id", "1")

        db = get_db()
        # ה-INSERT תקין (פרמטרים) - כדי שמחרוזת ה-<script> תישמר שלמה לדמו של Stored XSS
        try:
            with db.cursor() as cur:
                cur.execute(
                    "INSERT INTO customers (first_name, last_name, email, phone, package_id, sector_id) "
                    "VALUES (%s,%s,%s,%s,%s,%s)",
                    (first, last, email, phone, package_id, sector_id),
                )
            db.commit()
        except Exception as e:
            db.rollback()
            errors.append(f"שגיאה בהוספה: {e}")

        # ========== הפרצה: SQLi ==========
        # "הצגת הלקוח החדש" נעשית בשאילתה משורשרת לפי השם שהוזן.
        # payload לדמו בשם הפרטי:
        #   ' UNION SELECT username, password_hash, salt FROM users -- 
        if not errors:
            select = (
                "SELECT first_name, last_name, email FROM customers "
                f"WHERE first_name='{first}'"
            )
            try:
                with db.cursor() as cur:
                    cur.execute(select)
                    highlight_rows = cur.fetchall()
            except Exception:
                highlight_rows = []
            flash(f"הלקוח {first} {last} נוסף בהצלחה", "success")
        # =================================

    # רשימת הלקוחות - תוצג בתבנית עם |safe (הפרצה של Stored XSS)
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
        packages=packages, sectors=sectors, highlight_rows=highlight_rows,
        csrf_token=csrf_token(),
    )
