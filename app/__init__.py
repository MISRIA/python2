from flask import Flask
from flask_login import LoginManager
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, scoped_session
from .models import Base, User
import os


def create_app():
    app = Flask(__name__, static_folder="static", template_folder="templates")
    app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-secret-change-me")

    db_url = os.environ.get("DATABASE_URL", f"sqlite:///{os.path.abspath('storage.db')}")
    engine = create_engine(db_url, echo=False, future=True)
    Base.metadata.bind = engine
    # Ensure tables exist (so /register works without manual db_init)
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
    db = scoped_session(session_factory)

    app.db = db
    app.engine = engine

    login_manager = LoginManager()
    login_manager.login_view = "login"
    login_manager.init_app(app)

    @login_manager.user_loader
    def load_user(user_id):
        with db() as s:
            return s.get(User, int(user_id))

    from .routes import bp as main_bp
    app.register_blueprint(main_bp)

    @app.teardown_appcontext
    def remove_session(exception=None):
        db.remove()

    return app


# Flask CLI helpers
def db_init():
    from .models import Base
    app = create_app()
    Base.metadata.create_all(app.engine)


def register_cli(app: Flask):
    @app.cli.command("db_init")
    def _db_init():
        db_init()


