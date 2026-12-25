# Comunication_LTD — פרויקט סיום סייבר

מערכת מידע מבוססת ווב לחברת תקשורת דמיונית, בפייתון (Flask) ו-MySQL.
הפרויקט מוגש בשתי גרסאות (branches):

- **`main`** — הגרסה **המאובטחת**. כל הפרצות של חלק ב׳ מתוקנות בה.
- **`vulnerable`** — הגרסה ה**פגיעה**, להדגמת ההתקפות (SQLi + Stored XSS).

> ⚠️ אין להריץ את branch `vulnerable` על שרת אמיתי או לחשוף אותו לרשת.

## דרישות
- Python 3.10+
- שרת MySQL (גרסה 5.7 ומעלה, או 8.0)

## התקנה

```bash
# 1. סביבה וירטואלית
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt

# 2. מסד הנתונים (סכמה + נתוני דוגמה)
mysql -u root -p < schema.sql

# 3. משתמש למסד (פעם אחת)
mysql -u root -p -e "CREATE USER 'comm_app'@'localhost' IDENTIFIED BY 'בחרו-סיסמה'; \
  GRANT ALL ON comunication_ltd.* TO 'comm_app'@'localhost'; FLUSH PRIVILEGES;"

# 4. קובץ סביבה (סודות — לא עולה לגיט)
cp .env.example .env
python -c "import secrets; print(secrets.token_hex(32))"   # מעתיקים ל-SECRET_KEY

# 5. הרצה
python app.py          # http://localhost:5000
```

## משתמשי דמו
| שם משתמש | סיסמה |
|----------|-------|
| admin | `Netw0rk#Safe2026` |
| demo  | `Comm#Ltd2026x` |

הסיסמאות נשמרות כ-HMAC-SHA256 + salt בלבד.

## מעבר בין הגרסאות
```bash
git checkout main         # מאובטח
git checkout vulnerable   # פגיע
```

## קובץ הקונפיגורציה `password_policy.json`
מנהל המערכת עורך את הקובץ, והשינוי נכנס לתוקף בבקשה הבאה בלי להפעיל מחדש.
השדות: אורך מינימלי, סוגי תווים נדרשים, היסטוריה, קובץ מילון, מספר ניסיונות התחברות, משך נעילה ותוקף טוקן איפוס.
קובץ פגום לא מפיל את המערכת — היא ממשיכה עם ההגדרות התקינות האחרונות.

## מבנה
```
app.py            נקודת כניסה
config.py         טעינת הגדרות מ-.env
db.py             חיבור למסד
policy_config.py  טעינה חמה של קובץ המדיניות
password_utils.py HMAC + salt + ולידציית סיסמה
security.py       CSRF, login_required, כותרות אבטחה
mailer.py         שליחת מייל + גיבוי לקונסול
routes/           מסך לכל סעיף
templates/ static/ תצוגה ועיצוב
schema.sql        טבלאות, Stored Procedure, נתוני דוגמה
```
