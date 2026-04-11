import os
import shutil
from collections import Counter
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


def decrypted_type_stats(decrypted_root: Path) -> Counter[str]:
    counts: Counter[str] = Counter()

    if not decrypted_root.is_dir():
        return counts

    for path in decrypted_root.rglob("*"):
        if not path.is_file():
            continue
        ext = path.suffix.lower()
        key = ext if ext else "(no extension)"
        counts[key] += 1

    return counts


def print_decrypted_stats(decrypted_root: Path) -> None:
    counts = decrypted_type_stats(decrypted_root)
    total = sum(counts.values())

    print(f"\nDecrypted output ({decrypted_root}): {total} file(s) by type")

    for ext, n in sorted(counts.items(), key=lambda x: (-x[1], x[0])):
        print(f"  {ext:16} {n}")

    print(
        "\n"
        "How to read these counts:\n"
        "  - (no extension) - payload has no known magic (not JPEG/PNG/…); "
        "Telegram also stores non-media blobs in the same cache layout.\n"
        "  - .gz.incomplete - gzip header is present but the stream is truncated "
        "(typical for unfinished downloads in cache); archivers will fail like WinRAR.\n"
        "  - After updating this tool, files that began with Telegram's "
        '"partial:" prefix are saved without it so images open normally.'
    )


def main():
    files = get_files()
    print(f"Found {len(files)} files in {USER_DATA_DIR}")

    key_data, version = read_tdf(KEY_PATH)
    salt, key_encrypted, info_encrypted = read_steams(key_data)

    local_key = get_local_key(salt)
    key_decrypted = decrypt_key(key_encrypted, local_key)

    for file in tqdm(files, desc="Decrypting files"):
        decrypt(
            src_file=file,
            dest_file=Path("decrypted") / file.relative_to(TELEGRAM_PATH),
            key=key_decrypted,
        )

    print_decrypted_stats(Path("decrypted"))

    files = get_files(Path("decrypted"))
    for file in tqdm(files, desc="Combining files"):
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
