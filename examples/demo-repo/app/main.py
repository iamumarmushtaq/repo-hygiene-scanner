from app import settings


def health():
    return {"ok": True, "debug": settings.DEBUG}
