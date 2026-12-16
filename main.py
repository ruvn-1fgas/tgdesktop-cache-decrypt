import os
import shutil
from collections import Counter
from pathlib import Path

from tqdm import tqdm

from account import extract_all, save_json
from settings import (
    ACCOUNT_OUTPUT_DIR,
    COMBINE_EXTENSIONS,
    DECRYPTED_COMBINED_DIR,
    DECRYPTED_DIR,
    KEY_PATH,
    TELEGRAM_PATH,
    USER_DATA_DIR,
    USER_DATA_DIR_PREFIX,
)
from utils import decrypt, decrypt_key, get_local_key, read_steams, read_tdf


def ensure_dir(path: Path, *, wipe: bool = True) -> None:
    if wipe and path.exists():
        shutil.rmtree(path)

    path.mkdir(parents=True, exist_ok=True)


def get_user_data_dirs(tdata: Path = TELEGRAM_PATH) -> list[Path]:
    """Media cache folders: user_data for the first account, user_data#N for others."""
    dirs = [
        d
        for d in tdata.iterdir()
        if d.is_dir()
        and (
            d.name == USER_DATA_DIR_PREFIX
            or d.name.startswith(USER_DATA_DIR_PREFIX + "#")
        )
    ]
    return sorted(dirs, key=lambda d: d.name)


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


def _print_account_stats(accounts: list[dict]) -> None:
    print(f"\nAccount data ({ACCOUNT_OUTPUT_DIR}):")
    if not accounts:
        print("  No accounts found")
        return

    for data in accounts:
        name = data["account"]
        print(f"\n  [{name}]")
        mtp = data.get("mtp_auth")
        if mtp:
            total_keys = len(mtp.get("auth_keys", []))
            print(
                f"    MTProto auth         : user_id={mtp['user_id']}, "
                f"dc={mtp['main_dc_id']}, keys={total_keys}"
            )
        else:
            print("    MTProto auth key     : not found")
        print(f"    Drafts               : {len(data.get('drafts', []))}")
        print(f"    Recent stickers      : {len(data.get('recent_stickers', []))}")
        print(f"    Faved stickers       : {len(data.get('faved_stickers', []))}")
        print(f"    Saved GIFs           : {len(data.get('saved_gifs', []))}")
        installed = data.get("installed_sticker_sets", [])
        featured = data.get("featured_sticker_sets", [])
        print(f"    Installed sticker sets: {len(installed)}")
        print(f"    Featured sticker sets : {len(featured)}")
        hb = data.get("recent_hashtags_bots", {})
        wh = len(hb.get("write_hashtags", []))
        sh = len(hb.get("search_hashtags", []))
        bots = len(hb.get("bots", []))
        print(f"    Write hashtags       : {wh}")
        print(f"    Search hashtags      : {sh}")
        print(f"    Recent inline bots   : {bots}")
        us = data.get("user_settings", {})
        print(f"    User settings keys   : {len(us)}")
        print(f"    Map entries          : {len(data.get('map_entries', []))}")
        if installed:
            print("    Installed sticker sets (run downloader.py to get images):")
            for s in installed[:10]:
                print(
                    f"      [{s.get('sticker_count', '?'):3}] "
                    f"{s.get('title', '?')!r:30}  {s.get('url', '')}"
                )


def main():
    for out_dir in (ACCOUNT_OUTPUT_DIR, DECRYPTED_DIR, DECRYPTED_COMBINED_DIR):
        ensure_dir(out_dir)

    key_data, version = read_tdf(KEY_PATH)
    streams = read_steams(key_data)
    if len(streams) < 2:
        raise SystemExit(
            f"Unexpected key_datas layout: {len(streams)} field(s), need at least 2"
        )
    # Fields: salt, encrypted local key, encrypted account info, then any
    # fields newer Telegram versions append (7.5 adds a 4th). Only the first
    # two are needed to recover the local key.
    salt, key_encrypted = streams[0], streams[1]

    local_key = get_local_key(salt)
    key_decrypted = decrypt_key(key_encrypted, local_key)

    print("\nExtracting account data...")
    accounts = extract_all(TELEGRAM_PATH, key_decrypted)
    save_json(accounts, ACCOUNT_OUTPUT_DIR)

    files = []
    for user_data_dir in get_user_data_dirs():
        dir_files = get_files(user_data_dir)
        print(f"Found {len(dir_files)} files in {user_data_dir}")
        files.extend(dir_files)

    for file in tqdm(files, desc="Decrypting files"):
        decrypt(
            src_file=file,
            dest_file=DECRYPTED_DIR / file.relative_to(TELEGRAM_PATH),
            key=key_decrypted,
        )

    print_decrypted_stats(DECRYPTED_DIR)

    files = get_files(DECRYPTED_DIR)
    for file in tqdm(files, desc="Combining files"):
        if not file.suffix.lstrip(".").lower() in COMBINE_EXTENSIONS:
            continue
        dest_file = DECRYPTED_COMBINED_DIR / file.name
        counter = 1
        while dest_file.exists():
            dest_file = DECRYPTED_COMBINED_DIR / f"{file.stem}_{counter}{file.suffix}"
            counter += 1
        shutil.copy2(file, dest_file)

    _print_account_stats(accounts)


if __name__ == "__main__":
    main()
