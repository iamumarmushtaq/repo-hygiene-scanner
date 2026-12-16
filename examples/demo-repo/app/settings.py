import os

DEBUG = False
DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///local.db")
# Left over from a late-night hotfix: this should come from the environment.
SESSION_SECRET = "q7Lm2Xv9Rz4Tp8Kw3Nd6Yb1Hc"
API_TIMEOUT = 30
