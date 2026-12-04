# language: Python 3.11, file: config.py
# environment loading and typed settings
import os

from dotenv import load_dotenv

load_dotenv()


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, ""))
    except ValueError:
        return default


def _id_set(name: str) -> set[int]:
    result: set[int] = set()
    for part in os.getenv(name, "").replace(" ", "").split(","):
        if not part:
            continue
        try:
            result.add(int(part))
        except ValueError:
            continue
    return result


DISCORD_TOKEN = os.getenv("DISCORD_TOKEN", "").strip()
GUILD_ID = _int("GUILD_ID", 0)
ADMIN_IDS = _id_set("ADMIN_IDS")

API_HOST = os.getenv("API_HOST", "0.0.0.0").strip()
API_PORT = _int("API_PORT", 8080)

TOKEN_SECRET = os.getenv("TOKEN_SECRET", "").strip()
TOKEN_TTL = _int("TOKEN_TTL", 3600)
ONLINE_WINDOW = _int("ONLINE_WINDOW", 300)

DB_PATH = os.getenv("DB_PATH", "auth.db").strip()
