"""
טעינת password_policy.json.
מנהל המערכת משנה את הקובץ - והשינוי נכנס לתוקף בבקשה הבאה, בלי להפעיל מחדש.
"""
import json
import logging
import os
import threading

from config import BASE_DIR

log = logging.getLogger(__name__)

POLICY_PATH = os.path.join(BASE_DIR, "password_policy.json")

# ערכי ברירת מחדל - הערכים מהמסמך. משמשים רק אם הקובץ פגום כבר בהפעלה הראשונה.
DEFAULTS = {
    "min_length": 10,
    "require_upper": True,
    "require_lower": True,
    "require_digit": True,
    "require_special": True,
    "history": 3,
    "dictionary_file": "dictionary.txt",
    "max_login_attempts": 3,
    "lockout_minutes": 15,
    "reset_token_minutes": 15,
}

# טווחים מותרים לכל מספר - כדי שערך כמו min_length=0 לא יבטל את הבדיקה
INT_RANGES = {
    "min_length": (4, 128),
    "history": (0, 24),
    "max_login_attempts": (1, 100),
    "lockout_minutes": (0, 1440),      # 0 = נעול עד איפוס סיסמה
    "reset_token_minutes": (1, 1440),
}
BOOL_KEYS = ["require_upper", "require_lower", "require_digit", "require_special"]

_lock = threading.Lock()
_policy = dict(DEFAULTS)
_dictionary = set()
_policy_mtime = None
_dict_mtime = None
_dict_path = None


def _validate(data):
    """מחזירה מילון תקין או זורקת ValueError עם הסבר."""
    if not isinstance(data, dict):
        raise ValueError("הקובץ חייב להכיל אובייקט JSON")
    clean = {}
    for key, (low, high) in INT_RANGES.items():
        value = data.get(key, DEFAULTS[key])
        # bool הוא גם int בפייתון - לא רוצים ש-true ייחשב כ-1
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"{key} חייב להיות מספר שלם")
        if not low <= value <= high:
            raise ValueError(f"{key} חייב להיות בין {low} ל-{high}")
        clean[key] = value
    for key in BOOL_KEYS:
        value = data.get(key, DEFAULTS[key])
        if not isinstance(value, bool):
            raise ValueError(f"{key} חייב להיות true או false")
        clean[key] = value
    dict_file = data.get("dictionary_file", DEFAULTS["dictionary_file"])
    if not isinstance(dict_file, str) or not dict_file.strip():
        raise ValueError("dictionary_file חסר")
    # רק שם קובץ בתוך תיקיית הפרויקט - בלי ../ ובלי נתיב מלא
    dict_path = os.path.realpath(os.path.join(BASE_DIR, dict_file))
    if not dict_path.startswith(os.path.realpath(BASE_DIR) + os.sep):
        raise ValueError("dictionary_file חייב להיות בתוך תיקיית הפרויקט")
    if not os.path.isfile(dict_path):
        raise ValueError(f"קובץ המילון {dict_file} לא נמצא")
    clean["dictionary_file"] = dict_file
    return clean, dict_path


def _load_dictionary(path):
    words = set()
    with open(path, encoding="utf-8") as f:
        for line in f:
            word = line.strip().lower()
            if word and not word.startswith("#"):
                words.add(word)
    return words


def _reload_if_changed():
    global _policy, _dictionary, _policy_mtime, _dict_mtime, _dict_path
    try:
        mtime = os.path.getmtime(POLICY_PATH)
    except OSError:
        if _policy_mtime is not None or not _dictionary:
            log.error("password_policy.json לא נמצא - ממשיכים עם ההגדרות האחרונות")
        mtime = None

    if mtime is not None and mtime != _policy_mtime:
        try:
            with open(POLICY_PATH, encoding="utf-8") as f:
                data = json.load(f)
            clean, dict_path = _validate(data)
            _policy = clean
            _dict_path = dict_path
            _dict_mtime = None  # לטעון מחדש גם את המילון
            log.info("מדיניות סיסמאות נטענה: %s", clean)
        except (ValueError, json.JSONDecodeError) as e:
            # קובץ פגום: לא קורסים ולא מבטלים בדיקות, נשארים עם האחרון שעבד
            log.error("password_policy.json לא תקין (%s) - נשארים עם ההגדרות הקודמות", e)
        _policy_mtime = mtime

    if _dict_path is None:
        _dict_path = os.path.join(BASE_DIR, _policy["dictionary_file"])
    try:
        dmtime = os.path.getmtime(_dict_path)
        if dmtime != _dict_mtime:
            _dictionary = _load_dictionary(_dict_path)
            _dict_mtime = dmtime
    except OSError:
        log.error("קובץ המילון לא נמצא - ממשיכים עם המילון הקודם")


def get_policy():
    with _lock:
        _reload_if_changed()
        return dict(_policy)


def get_dictionary():
    with _lock:
        _reload_if_changed()
        return _dictionary
