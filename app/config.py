import os
import secrets

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./vulntracker.db")
SECRET_KEY = os.getenv("SECRET_KEY")
if not SECRET_KEY and os.getenv("ENVIRONMENT", "development") == "production":
    raise RuntimeError("SECRET_KEY must be supplied in production")
SECRET_KEY = SECRET_KEY or secrets.token_urlsafe(32)
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "30"))
ADMIN_API_KEY = os.getenv("ADMIN_API_KEY", "")
NOTIFY_SERVICE_URL = os.getenv("NOTIFY_SERVICE_URL", "http://localhost:3001")
SERVICE_KEY = os.getenv("SERVICE_KEY", "")
