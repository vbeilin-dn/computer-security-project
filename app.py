"""
Comunication_LTD - נקודת הכניסה לאפליקציה.
גרסה פגיעה - לצורכי הדגמה בלבד!
"""
import logging
from datetime import timedelta

from flask import Flask

import config
from db import close_db
from security import add_security_headers

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")


def create_app():
    app = Flask(__name__)
    app.secret_key = config.SECRET_KEY

    # הגדרות עוגיית ה-session
    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,     # JavaScript לא יכול לקרוא את העוגייה
        SESSION_COOKIE_SAMESITE="Lax",    # הגנה נוספת מ-CSRF
        SESSION_COOKIE_SECURE=config.SESSION_COOKIE_SECURE,  # true רק ב-HTTPS
        PERMANENT_SESSION_LIFETIME=timedelta(hours=2),
    )

    app.teardown_appcontext(close_db)
    app.after_request(add_security_headers)

    from routes.register import bp as register_bp
    from routes.login import bp as login_bp
    from routes.system import bp as system_bp
    from routes.forgot import bp as forgot_bp
    from routes.change_password import bp as change_bp

    app.register_blueprint(register_bp)
    app.register_blueprint(login_bp)
    app.register_blueprint(system_bp)
    app.register_blueprint(forgot_bp)
    app.register_blueprint(change_bp)

    @app.route("/")
    def index():
        from flask import redirect, session, url_for
        if session.get("user_id"):
            return redirect(url_for("system.system"))
        return redirect(url_for("login.login"))

    return app


app = create_app()

if __name__ == "__main__":
    app.run(debug=True, port=5000)
