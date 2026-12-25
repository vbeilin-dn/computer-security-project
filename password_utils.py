"""
מודול הסיסמה המשותף - כולם משתמשים רק בפונקציות האלה.
שמירה: HMAC-SHA256 עם salt אקראי לכל משתמש.
"""
import hashlib
import hmac
import os
import re
import unicodedata

from policy_config import get_dictionary, get_policy

MAX_PASSWORD_LENGTH = 128  # מגבלה עליונה כדי שלא ישלחו סיסמה של מגה ויתקעו את השרת
SPECIAL_RE = re.compile(r"[^A-Za-z0-9\s]")


def _normalize(password):
    # אותו תו יכול להגיע בשני קידודי Unicode שונים (למשל ממקלדת אחרת).
    # מנרמלים כדי שאותה סיסמה תמיד תיתן אותו hash.
    return unicodedata.normalize("NFC", password)


def generate_salt():
    """16 בתים אקראיים מ-os.urandom, נשמרים כ-hex (32 תווים)."""
    return os.urandom(16).hex()


def hash_password(password, salt):
    return hmac.new(
        bytes.fromhex(salt),
        _normalize(password).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def verify_password(password, salt, stored_hash):
    # compare_digest משווה בזמן קבוע - לא מדליף כמה תווים נכונים
    return hmac.compare_digest(hash_password(password, salt), stored_hash)


def _is_dictionary_word(password):
    words = get_dictionary()
    lower = password.lower()
    if lower in words:
        return True
    # "Welcome2024!" -> "welcome". תופס מילה נפוצה עם מספרים/סימנים מסביב
    letters_only = re.sub(r"[^a-z]", "", lower)
    return len(letters_only) >= 4 and letters_only in words


def validate_password(password, username=None):
    """מחזירה רשימת שגיאות. רשימה ריקה = הסיסמה תקינה."""
    policy = get_policy()
    errors = []

    if not isinstance(password, str) or password == "":
        return ["יש להזין סיסמה"]
    if len(password) > MAX_PASSWORD_LENGTH:
        return [f"הסיסמה ארוכה מדי (עד {MAX_PASSWORD_LENGTH} תווים)"]
    if password != password.strip():
        errors.append("הסיסמה לא יכולה להתחיל או להסתיים ברווח")
    if len(password) < policy["min_length"]:
        errors.append(f"הסיסמה חייבת להכיל לפחות {policy['min_length']} תווים")
    if policy["require_upper"] and not re.search(r"[A-Z]", password):
        errors.append("חסרה אות גדולה באנגלית")
    if policy["require_lower"] and not re.search(r"[a-z]", password):
        errors.append("חסרה אות קטנה באנגלית")
    if policy["require_digit"] and not re.search(r"[0-9]", password):
        errors.append("חסרה ספרה")
    if policy["require_special"] and not SPECIAL_RE.search(password):
        errors.append("חסר תו מיוחד (למשל ! @ # $)")
    if _is_dictionary_word(password):
        errors.append("הסיסמה נמצאת ברשימת הסיסמאות הנפוצות")
    if username and len(username) >= 3 and username.lower() in password.lower():
        errors.append("הסיסמה לא יכולה להכיל את שם המשתמש")
    return errors


def matches_history(password, history_rows):
    """בודקת אם הסיסמה זהה לאחת מהסיסמאות הקודמות (כל אחת עם ה-salt שלה)."""
    for row in history_rows:
        if verify_password(password, row["salt"], row["password_hash"]):
            return True
    return False
