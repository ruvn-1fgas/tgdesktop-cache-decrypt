import os
import shutil
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()


def ensure_dir(path: str, *, wipe: bool = True) -> None:
    if wipe and os.path.exists(path):
        shutil.rmtree(path)

    os.makedirs(path, exist_ok=True)


ensure_dir("decrypted_account")
ensure_dir("decrypted")
ensure_dir("decrypted_combined")


TELEGRAM_PATH = Path(
    os.getenv("TELEGRAM_PATH", "C:/ProgramData/Telegram Desktop/tdata")
)
KEY_PATH = TELEGRAM_PATH / "key_datas"
USER_DATA_DIR = TELEGRAM_PATH / "user_data"

BLOCK_SIZE = 16

HEADER_PARTS_SIZES = {
    "HEADER_SIZE": 4,
    "SALT_SIZE": 64,
    "FORMAT_SIZE": 1,
    "RESERVED1_SIZE": 3,
    "RESERVED2_SIZE": 4,
    "APP_VER_SIZE": 8,
    "CHECK_SUM_SIZE": 32,
}

ACCOUNT_OUTPUT_DIR = Path("decrypted_account")
DECRYPTED_DIR = Path("decrypted")
DECRYPTED_COMBINED_DIR = Path("decrypted_combined")

COMBINE_EXTENSIONS = [
    "png",
    "jpg",
    "webp",
    "gif",
    "mp4",
    "webm",
    "mov",
]
