import os
import shutil
from pathlib import Path

from tqdm import tqdm

from settings import COMBINE_EXTENSIONS, KEY_PATH, TELEGRAM_PATH, USER_DATA_DIR
from utils import decrypt, decrypt_key, get_local_key, read_steams, read_tdf


def get_files(folder: Path = USER_DATA_DIR) -> list[Path]:
    files = []

    for root, _, filenames in os.walk(folder):
        for filename in filenames:
            if filename in ["version", "binlog"]:
                continue
            files.append(Path(root) / filename)

    return files


def main():
    files = get_files()
    print(f"Found {len(files)} files in {USER_DATA_DIR}")

    key_data, version = read_tdf(KEY_PATH)
    salt, key_encrypted, info_encrypted = read_steams(key_data)

    local_key = get_local_key(salt)
    key_decrypted = decrypt_key(key_encrypted, local_key)

    for file in tqdm(files):
        decrypt(
            src_file=file,
            dest_file=Path("decrypted") / file.relative_to(TELEGRAM_PATH),
            key=key_decrypted,
        )

    files = get_files(Path("decrypted"))
    for file in tqdm(files):
        if not file.suffix.lstrip(".").lower() in COMBINE_EXTENSIONS:
            continue
        dest_file = Path("decrypted_combined") / file.name
        counter = 1
        while dest_file.exists():
            dest_file = (
                Path("decrypted_combined") / f"{file.stem}_{counter}{file.suffix}"
            )
            counter += 1
        shutil.copy2(file, dest_file)


if __name__ == "__main__":
    main()
