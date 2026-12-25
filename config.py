"""הגדרות שנטענות מקובץ .env - אין כאן סיסמאות או מפתחות בקוד."""
import os
from dotenv import load_dotenv

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))


def _required(name):
    value = os.environ.get(name, "").strip()
    if not value:
        # עדיף שהאפליקציה לא תעלה בכלל מאשר שתעלה עם מפתח ברירת מחדל שכולם מכירים
        raise RuntimeError(
            f"חסר משתנה סביבה {name}. העתיקו את .env.example ל-.env ומלאו אותו."
        )
    return value


SECRET_KEY = _required("SECRET_KEY")

DB_HOST = os.environ.get("DB_HOST", "localhost")
DB_PORT = int(os.environ.get("DB_PORT", "3306"))
DB_USER = _required("DB_USER")
DB_PASSWORD = os.environ.get("DB_PASSWORD", "")
DB_NAME = os.environ.get("DB_NAME", "comunication_ltd")

MAIL_MODE = os.environ.get("MAIL_MODE", "console").lower()
MAIL_SERVER = os.environ.get("MAIL_SERVER", "")
MAIL_PORT = int(os.environ.get("MAIL_PORT", "587"))
MAIL_USERNAME = os.environ.get("MAIL_USERNAME", "")
MAIL_PASSWORD = os.environ.get("MAIL_PASSWORD", "")
MAIL_FROM = os.environ.get("MAIL_FROM", "") or MAIL_USERNAME
MAIL_FALLBACK_CONSOLE = os.environ.get("MAIL_FALLBACK_CONSOLE", "1") == "1"

SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true"
