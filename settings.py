import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()


TELEGRAM_PATH = Path(
    os.getenv("TELEGRAM_PATH", "C:/ProgramData/Telegram Desktop/tdata")
)
KEY_PATH = TELEGRAM_PATH / "key_datas"
USER_DATA_DIR = TELEGRAM_PATH / "user_data"
# Extra accounts store their media cache in user_data#2, user_data#3, ...
USER_DATA_DIR_PREFIX = "user_data"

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
