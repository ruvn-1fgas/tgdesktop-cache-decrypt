import json
import struct
from io import BytesIO
from pathlib import Path

from utils import (
    decrypt_local,
    read_int32,
    read_int64,
    read_qt_bytearray,
    read_str,
    read_tdf,
    read_uint32,
    read_uint64,
)

LSK = {
    "UserMap": 0x00,
    "Draft": 0x01,
    "DraftPosition": 0x02,
    "LegacyImages": 0x03,
    "Locations": 0x04,
    "LegacyStickerImages": 0x05,
    "LegacyAudios": 0x06,
    "RecentStickersOld": 0x07,
    "BackgroundOldOld": 0x08,
    "UserSettings": 0x09,
    "RecentHashtagsAndBots": 0x0A,
    "StickersOld": 0x0B,
    "SavedPeersOld": 0x0C,
    "ReportSpamStatusesOld": 0x0D,
    "SavedGifsOld": 0x0E,
    "SavedGifs": 0x0F,
    "StickersKeys": 0x10,  # 4 keys: installed, featured, recent, archived
    "TrustedPeers": 0x11,
    "FavedStickers": 0x12,
    "ExportSettings": 0x13,
    "BackgroundOld": 0x14,
    "SelfSerialized": 0x15,
    "MasksKeys": 0x16,  # 3 keys: installed, recent, archived
    "CustomEmojiKeys": 0x17,  # 3 keys: installed, featured, archived
    "SearchSuggestions": 0x18,
    "WebviewTokens": 0x19,  # 2 QByteArrays
    "RoundPlaceholder": 0x1A,
    "InlineBotsDownloads": 0x1B,
    "MediaLastPlaybackPositions": 0x1C,
    "BotStorages": 0x1D,
    "Prefs": 0x1E,
    "WalletKey": 0x1F,
    "WalletEngineKey": 0x20,
    "WalletEngineStorages": 0x21,
}

LSK_BY_VALUE: dict[int, str] = {v: k for k, v in LSK.items()}

_LSK_MULTI_PEER = {LSK["Draft"], LSK["DraftPosition"], LSK["BotStorages"]}

_LSK_SINGLE_KEY = {
    LSK["Locations"],
    LSK["TrustedPeers"],
    LSK["RecentStickersOld"],
    LSK["SavedGifsOld"],
    LSK["SavedGifs"],
    LSK["FavedStickers"],
    LSK["UserSettings"],
    LSK["RecentHashtagsAndBots"],
    LSK["ExportSettings"],
    LSK["SearchSuggestions"],
    LSK["RoundPlaceholder"],
    LSK["InlineBotsDownloads"],
    LSK["MediaLastPlaybackPositions"],
    LSK["Prefs"],
    LSK["StickersOld"],
    LSK["SavedPeersOld"],
    LSK["ReportSpamStatusesOld"],
    LSK["WalletKey"],
    LSK["WalletEngineKey"],
}

_DBI_MTP_AUTHORIZATION = 0x4B

_WIDE_IDS_TAG = 0xFFFFFFFFFFFFFFFF

MTP_AUTH_KEY_SIZE = 256


def _to_file_part(val: int) -> str:
    result = []
    for _ in range(16):
        v = val & 0x0F
        result.append(chr(ord("0") + v) if v < 10 else chr(ord("A") + v - 10))
        val >>= 4
    return "".join(result)


def find_account_folders(tdata: Path) -> list[Path]:
    hex_chars = set("0123456789abcdefABCDEF")
    return [
        d
        for d in tdata.iterdir()
        if d.is_dir() and len(d.name) == 16 and all(c in hex_chars for c in d.name)
    ]


def find_mtp_auth_files(
    tdata: Path, account_folders: list[Path]
) -> list[tuple[Path, Path]]:
    found: list[tuple[Path, Path]] = []
    for folder in account_folders:
        for suffix in ("s", "0", "1"):
            candidate = tdata / (folder.name + suffix)
            if candidate.is_file():
                found.append((folder, candidate))
                break
    return found


def read_lsk_file(folder: Path, file_key: int, key: bytes) -> bytes | None:
    name = _to_file_part(file_key)
    for suffix in ("s", "0", "1", ""):
        path = folder / (name + suffix)
        if not path.exists():
            continue
        try:
            data, _ = read_tdf(path)
            encrypted = read_qt_bytearray(BytesIO(data))
            if not encrypted:
                continue
            result = decrypt_local(encrypted, key)
            return result["data"]
        except Exception:
            continue
    return None


def _read_map(folder: Path, key: bytes) -> bytes | None:
    """
    Decrypt the account map TDF.

    Map file structure (storage_account.cpp writeMap):
      TDF body:
        QByteArray legacySalt          (null -> 0xFFFFFFFF)
        QByteArray legacyKeyEncrypted  (null -> 0xFFFFFFFF)
        QByteArray mapEncrypted        (the actual encrypted blob)
    """
    for name in ("maps", "map0", "map1", "map"):
        path = folder / name
        if not path.exists():
            continue
        try:
            data, _ = read_tdf(path)
            body = BytesIO(data)
            read_qt_bytearray(body)  # legacySalt   (null)
            read_qt_bytearray(body)  # legacyKeyEncrypted (null)
            map_encrypted = read_qt_bytearray(body)
            if not map_encrypted:
                continue
            result = decrypt_local(map_encrypted, key)
            return result["data"]
        except Exception:
            continue
    return None


MapEntry = dict  # {lsk_type, lsk_name, file_keys: list[int], peer_id: int|None}


def parse_map(data: bytes) -> list[MapEntry]:
    """
    Parse the decrypted map payload (from _read_map).

    Returns a flat list of entries.  Each entry:
      lsk_type   int
      lsk_name   str
      file_keys  list[int]   (usually one; StickersKeys has 4, MasksKeys/CustomEmojiKeys have 3)
      peer_id    int | None  (set for Draft / BotStorages)
    """
    stream = BytesIO(data)
    entries: list[MapEntry] = []

    while stream.tell() < len(data) - 3:
        try:
            lsk_type = read_uint32(stream)
        except struct.error:
            break

        lsk_name = LSK_BY_VALUE.get(lsk_type, f"unknown_0x{lsk_type:02x}")

        try:
            if lsk_type in _LSK_MULTI_PEER:
                count = read_uint32(stream)
                for _ in range(count):
                    # writeMap: stream << quint64(value=file_key) << SerializePeerId(key=peer)
                    file_key = read_uint64(stream)
                    peer_id = read_uint64(stream)
                    entries.append(
                        {
                            "lsk_type": lsk_type,
                            "lsk_name": lsk_name,
                            "file_keys": [file_key],
                            "peer_id": peer_id,
                        }
                    )

            elif lsk_type == LSK["StickersKeys"]:
                # 4 keys: installed, featured, recent, archived
                keys = [read_uint64(stream) for _ in range(4)]
                entries.append(
                    {
                        "lsk_type": lsk_type,
                        "lsk_name": lsk_name,
                        "file_keys": keys,
                        "peer_id": None,
                    }
                )

            elif lsk_type in (LSK["MasksKeys"], LSK["CustomEmojiKeys"]):
                # 3 keys: installed, (featured/recent), archived
                keys = [read_uint64(stream) for _ in range(3)]
                entries.append(
                    {
                        "lsk_type": lsk_type,
                        "lsk_name": lsk_name,
                        "file_keys": keys,
                        "peer_id": None,
                    }
                )

            elif lsk_type == LSK["WalletEngineStorages"]:
                # count * (file_key, QString name)
                count = read_uint32(stream)
                keys = []
                names = []
                for _ in range(count):
                    keys.append(read_uint64(stream))
                    names.append(read_str(stream))
                entries.append(
                    {
                        "lsk_type": lsk_type,
                        "lsk_name": lsk_name,
                        "file_keys": keys,
                        "names": names,
                        "peer_id": None,
                    }
                )

            elif lsk_type == LSK["WebviewTokens"]:
                # 2 QByteArrays - no file_key
                read_qt_bytearray(stream)
                read_qt_bytearray(stream)

            elif lsk_type == LSK["SelfSerialized"]:
                # QByteArray - no file_key
                read_qt_bytearray(stream)

            elif lsk_type in (LSK["BackgroundOldOld"], LSK["BackgroundOld"]):
                # 1 or 2 quint64 background keys (legacy, not useful)
                read_uint64(stream)
                if lsk_type == LSK["BackgroundOld"]:
                    read_uint64(stream)

            elif lsk_type in (
                LSK["LegacyImages"],
                LSK["LegacyStickerImages"],
                LSK["LegacyAudios"],
            ):
                # legacy: count * (file_key, first, second, size)
                count = read_uint32(stream)
                for _ in range(count):
                    stream.read(8 + 8 + 8 + 4)  # key + first + second + size

            elif lsk_type in _LSK_SINGLE_KEY:
                file_key = read_uint64(stream)
                entries.append(
                    {
                        "lsk_type": lsk_type,
                        "lsk_name": lsk_name,
                        "file_keys": [file_key],
                        "peer_id": None,
                    }
                )

            else:
                # Unknown - try to skip one uint64 and keep going
                stream.read(8)

        except struct.error:
            break

    return entries


def parse_mtp_auth_file(path: Path, key: bytes) -> dict | None:
    """
    Read and parse a TG Desktop MTP authorization file (tdata/<name>s).

    File structure (writeMtpData):
      TDF body: one QByteArray (the encrypted blob)
    Decrypted payload:
      quint32  dbiMtpAuthorization
      QByteArray serialized          <- the MTP auth blob

    serialized format (modern, kWideIdsTag = 0xFFFFFFFFFFFFFFFF):
      quint64  kWideIdsTag
      quint64  userId
      qint32   mainDcId
      qint32   keys_count
      for each: qint32 dcId + 256 raw bytes (auth key)
      qint32   keysToDestroy_count
      for each: qint32 dcId + 256 raw bytes

    Returns: { user_id, main_dc_id, auth_keys: [{dc_id, auth_key_hex}] }
    """
    try:
        data, _ = read_tdf(path)
        body = BytesIO(data)
        encrypted = read_qt_bytearray(body)
        if not encrypted:
            return None
        result = decrypt_local(encrypted, key)

        payload = BytesIO(result["data"])
        block_id = read_uint32(payload)
        if block_id != _DBI_MTP_AUTHORIZATION:
            return None
        serialized = read_qt_bytearray(payload)
        if not serialized:
            return None

        return _parse_mtp_serialized(serialized)
    except Exception:
        return None


def _parse_mtp_serialized(serialized: bytes) -> dict | None:
    try:
        stream = BytesIO(serialized)

        # First two qint32 fields may be kWideIdsTag split or legacy userId+mainDcId
        first = read_uint32(stream)  # legacy: userId high bits  / modern: tag high
        second = read_uint32(stream)  # legacy: mainDcId          / modern: tag low

        combined = (first << 32) | second
        if combined == _WIDE_IDS_TAG:
            # Modern format
            user_id = read_uint64(stream)
            main_dc_id = read_int32(stream)
        else:
            # Legacy format
            user_id = first
            main_dc_id = second

        def read_key_list(s: BytesIO) -> list[dict]:
            count = read_int32(s)
            if count < 0 or count > 100:
                return []
            result = []
            for _ in range(count):
                dc_id = read_int32(s)
                key_data = s.read(MTP_AUTH_KEY_SIZE)
                if len(key_data) != MTP_AUTH_KEY_SIZE:
                    break
                result.append({"dc_id": dc_id, "auth_key_hex": key_data.hex()})
            return result

        auth_keys = read_key_list(stream)
        keys_to_destroy = read_key_list(stream)

        return {
            "user_id": user_id,
            "main_dc_id": main_dc_id,
            "auth_keys": auth_keys,
            "keys_to_destroy": keys_to_destroy,
        }
    except Exception:
        return None


def _skip_image_location(stream: BytesIO) -> None:
    tag = read_int32(stream)
    if (
        tag == -2147483648
    ):  # kModernImageLocationTag = std::numeric_limits<qint32>::min()
        read_qt_bytearray(stream)
    else:
        # tag IS the width; skip height(4) + dc(4) + volume(8) + local(4) + secret(8)
        stream.read(28)
        read_qt_bytearray(stream)  # fileReference


_STICKER_DOCUMENT_TYPE = 3  # DocumentType::StickerDocument
_DOC_KVERSION_TAG = 0x7FFFFFFF  # Serialize::Document kVersionTag


def _skip_document(stream: BytesIO) -> None:
    """Skip one serialized Document from the stream (modern version-6 format).

    Format (serialize_document.cpp, Serialize::Document::writeToStream):
      quint64 id, quint64 access, qint32 date
      QByteArray fileReference
      qint32 versionTag (= 0x7FFFFFFF), qint32 version (= 6)
      QString name, QString mime
      qint32 dc, qint32 size, qint32 width, qint32 height, qint32 type
      [if StickerDocument] QString alt, qint32 typeOfSet,
                            qint64 duration, qint32 isPremium, qint32 useTextColor
      [else]                qint64 duration
      ImageLocation thumbnail, qint32 thumbnailByteSize
      ImageLocation videoThumbnail, qint32 videoThumbnailByteSize  [if doc_version >= 1]
      qint32 inlineThumbnailIsPath, QByteArray inlineThumbnailBytes [if doc_version >= 2]
    """
    stream.read(8 + 8 + 4)  # id + access + date
    read_qt_bytearray(stream)  # fileReference
    v_tag = read_int32(stream)  # versionTag
    doc_version = read_int32(stream) if v_tag == _DOC_KVERSION_TAG else 0
    read_str(stream)  # filename
    read_str(stream)  # mime
    stream.read(4 + 4 + 4 + 4)  # dc + size + width + height
    doc_type = read_int32(stream)

    if doc_type == _STICKER_DOCUMENT_TYPE:
        read_str(stream)  # alt (emoji)
        stream.read(4)  # typeOfSet
        if doc_version >= 6:
            stream.read(8 + 4 + 4)  # duration + isPremium + useTextColor
        elif doc_version >= 3:
            stream.read(4)  # oldDuration (milliseconds as qint32)
            if doc_version >= 4:
                stream.read(4)  # isPremium
                if doc_version >= 5:
                    stream.read(4)  # useTextColor
    else:
        if doc_version >= 6:
            stream.read(8)  # duration
        else:
            stream.read(4)  # oldDuration

    _skip_image_location(stream)  # thumbnail
    stream.read(4)  # thumbnailByteSize
    if doc_version >= 1:
        _skip_image_location(stream)  # video thumbnail
        stream.read(4)  # videoThumbnailByteSize
        if doc_version >= 2:
            stream.read(4)  # inlineThumbnailIsPath
            read_qt_bytearray(stream)  # inlineThumbnailBytes


_PEER_kVersionTag = 0x77FFFFFFFFFFFFFF


def _deserialize_peer_id(serialized: int) -> tuple[int, str]:
    """Decode a serialized PeerId into (bare_id, peer_type_str).

    PeerId stores the type shift in bits 48-55:
      0 -> user, 1 -> chat, 2 -> channel  (data_peer_id.h)
    """
    peer_type_bits = (serialized >> 48) & 0xFF
    bare_id = serialized & 0xFFFFFFFFFFFF
    type_name = {0: "user", 1: "chat", 2: "channel"}.get(
        peer_type_bits, f"unknown_{peer_type_bits}"
    )
    return bare_id, type_name


def _read_bot_peer(stream: BytesIO, tdf_version: int) -> dict | None:
    """Read one Serialize::writePeer record and return basic peer info.

    serialize_peer.cpp writePeer layout (modern kVersionTag = 3):
      quint64 peerIdSerialized
      quint64 kVersionTag
      qint32 version (= 3)
      quint64 photoId
      ImageLocation userpic
      qint32 photoHasVideo              [if version > 0]
      [user]  first + last + phone + username + access(8) + flags(4)[>=9012]
              + inlinePlaceholder[>=9016] + lastseen(4) + contact(4)
              + botInfoVersion(4) + supportsGuestChat(4)[version>2]
      [chat]  name + count(4) + date(4) + version(4) + field1(4) + field2(4)
              + flags(4) + inviteLink
      [chan]  name + access(8) + date(4) + version(4) + oldForbidden(4)
              + flags(4) + inviteLink
    """
    try:
        peer_id_serialized = read_uint64(stream)
        bare_id, peer_type = _deserialize_peer_id(peer_id_serialized)

        v_tag = read_uint64(stream)
        if v_tag == _PEER_kVersionTag:
            peer_version = read_int32(stream)
            _photo_id = read_uint64(stream)
        else:
            peer_version = 0
            _photo_id = v_tag

        _skip_image_location(stream)  # userpic location

        if peer_version > 0:
            stream.read(4)  # photoHasVideo

        if peer_type == "user":
            first = read_str(stream)
            last = read_str(stream)
            phone = read_str(stream)
            username = read_str(stream)
            _access = read_uint64(stream)
            if tdf_version >= 9012:
                stream.read(4)  # flags
            if tdf_version >= 9016:
                read_str(stream)  # inlinePlaceholder
            stream.read(4)  # lastseen (quint32)
            stream.read(4)  # contact (qint32)
            stream.read(4)  # botInfoVersion (qint32)
            if peer_version > 2:
                stream.read(4)  # supportsGuestChat
            return {
                "peer_id": bare_id,
                "peer_type": peer_type,
                "name": f"{first} {last}".strip(),
                "username": username,
                "phone": phone,
            }
        elif peer_type == "chat":
            name = read_str(stream)
            stream.read(4 + 4 + 4 + 4 + 4)  # count + date + version + field1 + field2
            stream.read(4)  # flags (quint32)
            read_str(stream)  # inviteLink
            return {"peer_id": bare_id, "peer_type": peer_type, "name": name}
        elif peer_type == "channel":
            name = read_str(stream)
            stream.read(8)  # access
            stream.read(4 + 4 + 4)  # date + legacy_version + oldForbidden
            stream.read(4)  # flags (quint32)
            read_str(stream)  # inviteLink
            return {"peer_id": bare_id, "peer_type": peer_type, "name": name}
        else:
            return {"peer_id": bare_id, "peer_type": peer_type, "name": ""}
    except Exception:
        return None


def parse_draft(data: bytes) -> dict | None:
    try:
        stream = BytesIO(data)
        text = read_str(stream)
        cursor = read_int64(stream)
        return {"text": text, "cursor_position": cursor}
    except Exception:
        return None


def parse_sticker_list(data: bytes) -> list[dict]:
    results = []
    try:
        stream = BytesIO(data)
        count = read_uint32(stream)
        for _ in range(count):
            doc_id = read_int64(stream)
            access_hash = read_int64(stream)
            date = read_int64(stream)
            results.append({"doc_id": doc_id, "access_hash": access_hash, "date": date})
    except Exception:
        pass
    return results


def parse_saved_gifs(data: bytes) -> list[dict]:
    results = []
    try:
        stream = BytesIO(data)
        count = read_uint32(stream)
        for _ in range(count):
            doc_id = read_int64(stream)
            access_hash = read_int64(stream)
            results.append({"doc_id": doc_id, "access_hash": access_hash})
    except Exception:
        pass
    return results


# DBI block IDs (storage/details/storage_settings_scheme.h)
_DBI_CACHE_SETTINGS = 0x5C  # qint64 + qint32 + qint64 + qint32
_DBI_SESSION_SETTINGS = 0x4D  # QByteArray
_DBI_RECENT_STICKERS = 0x26  # QList<QPair<quint64,quint16>>
_DBI_SCALE_PERCENT = 0x58  # qint32
_DBI_THEME_KEY = 0x54  # quint64(day) + quint64(night) + quint32(nightMode)
_DBI_THEME_KEY_OLD = 0x47  # quint64
_DBI_LANG_PACK_KEY = 0x4E  # quint64
_DBI_LANGUAGES_KEY = 0x5A  # quint64
_DBI_AUTO_UPDATE = 0x0C  # qint32
_DBI_APPLICATION_SETTINGS = 0x5E  # QByteArray (opaque)
_DBI_BACKGROUND_KEY = 0x61  # quint64(day) + quint64(night)
_DBI_POWER_SAVING = 0x57  # qint32
_DBI_CONNECTION_TYPE_OLD = 0x4F  # complex (stop on this)


def parse_sticker_sets(data: bytes) -> list[dict]:
    """Parse an installed/featured sticker-sets LSK payload.

    Format (storage_account.cpp writeStickerSets):
      quint32 kStickersVersionTag (0xFFFFFFFF)
      qint32  version  (currently 4)
      qint32  count
      for each set:
        quint64 setId + accessHash + hash
        QString title + shortName
        qint32 scnt (negative = not loaded)
        qint32 flags + installDate
        [if version>2] quint64 thumbnailDocumentId, [if version>3] qint32 thumbnailType
        ImageLocation thumbnail
        [if scnt>=0] scnt * Document
                     qint32 datesCount + datesCount * qint32
                     qint32 emojiCount + emojiCount * (QString + qint32 + stickCount*quint64)
      qint32 orderCount + orderCount * quint64  (order list, ignored)

    Returns [{set_id, access_hash, hash, title, short_name,
              sticker_count, flags, install_date, url}].
    """
    results: list[dict] = []
    try:
        stream = BytesIO(data)
        version_tag = read_uint32(stream)
        if version_tag != 0xFFFFFFFF:  # kStickersVersionTag
            return results
        version = read_int32(stream)
        if version < 2:
            return results
        count = read_int32(stream)
        if count < 0 or count > 1000:
            return results

        for _ in range(count):
            set_id = read_uint64(stream)
            access_hash = read_uint64(stream)
            set_hash = read_uint64(stream)
            title = read_str(stream)
            short_name = read_str(stream)
            scnt = read_int32(stream)
            flags = read_int32(stream)
            install_date = read_int32(stream)
            if version > 2:
                read_uint64(stream)  # thumbnailDocumentId
                if version > 3:
                    read_int32(stream)  # thumbnailType
            _skip_image_location(stream)  # thumbnail

            entry: dict = {
                "set_id": set_id,
                "access_hash": access_hash,
                "hash": set_hash,
                "title": title,
                "short_name": short_name,
                "sticker_count": abs(scnt),
                "flags": flags,
                "install_date": install_date,
            }
            if short_name:
                entry["url"] = f"https://t.me/addstickers/{short_name}"

            if scnt < 0:
                results.append(entry)
                continue

            # Skip individual sticker documents
            for _j in range(scnt):
                try:
                    _skip_document(stream)
                except Exception:
                    results.append(entry)
                    return results  # can't continue safely

            # dates: qint32 count + count * qint32
            dates_count = read_int32(stream)
            if dates_count > 0:
                stream.read(dates_count * 4)

            # emoji map: qint32 count + count * (QString + qint32 + stickCount * quint64)
            emoji_count = read_int32(stream)
            for _j in range(emoji_count):
                read_str(stream)  # emoji string
                stick_cnt = read_int32(stream)
                stream.read(stick_cnt * 8)  # sticker doc IDs

            results.append(entry)

    except Exception:
        pass
    return results


def parse_user_settings(data: bytes) -> dict:
    """Parse a UserSettings LSK payload (or any settings stream).

    The account-level UserSettings file contains:
      dbiCacheSettings  -> cache size/time limits
      dbiSessionSettings -> opaque session QByteArray
      dbiRecentStickers -> [(doc_id, score)] list

    The global settings file can additionally contain:
      dbiScalePercent, dbiThemeKey, dbiLangPackKey, dbiAutoUpdate,
      dbiApplicationSettings, dbiBackgroundKey, dbiPowerSaving …

    All are parsed here; unknown block IDs stop parsing early.
    """
    out: dict = {}
    try:
        stream = BytesIO(data)
        while stream.tell() < len(data) - 3:
            block_id = read_uint32(stream)

            if block_id == _DBI_CACHE_SETTINGS:
                out["cache_total_size_limit"] = read_int64(stream)
                out["cache_total_time_limit"] = read_int32(stream)
                out["cache_big_file_size_limit"] = read_int64(stream)
                out["cache_big_file_time_limit"] = read_int32(stream)

            elif block_id == _DBI_SESSION_SETTINGS:
                session_data = read_qt_bytearray(stream)
                out["session_settings_size"] = len(session_data)

            elif block_id == _DBI_RECENT_STICKERS:
                # QList<QPair<quint64, quint16>> written as: qint32 count + items
                count = read_int32(stream)
                stickers = []
                for _ in range(max(0, count)):
                    doc_id = read_uint64(stream)
                    score = struct.unpack(">H", stream.read(2))[0]  # quint16
                    stickers.append({"doc_id": doc_id, "score": score})
                out["recent_stickers"] = stickers

            elif block_id == _DBI_SCALE_PERCENT:
                out["ui_scale_percent"] = read_int32(stream)

            elif block_id == _DBI_THEME_KEY:
                out["theme_key_day"] = read_uint64(stream)
                out["theme_key_night"] = read_uint64(stream)
                out["theme_night_mode"] = bool(read_uint32(stream))

            elif block_id == _DBI_THEME_KEY_OLD:
                out["theme_key_legacy"] = read_uint64(stream)

            elif block_id == _DBI_LANG_PACK_KEY:
                out["lang_pack_key"] = read_uint64(stream)

            elif block_id == _DBI_LANGUAGES_KEY:
                out["languages_key"] = read_uint64(stream)

            elif block_id == _DBI_AUTO_UPDATE:
                out["auto_update"] = bool(read_int32(stream))

            elif block_id == _DBI_APPLICATION_SETTINGS:
                app_data = read_qt_bytearray(stream)
                out["application_settings_size"] = len(app_data)

            elif block_id == _DBI_BACKGROUND_KEY:
                out["background_key_day"] = read_uint64(stream)
                out["background_key_night"] = read_uint64(stream)

            elif block_id == _DBI_POWER_SAVING:
                out["power_saving_flags"] = read_int32(stream)

            elif block_id == _DBI_CONNECTION_TYPE_OLD:
                conn_type = read_int32(stream)
                out["connection_type_raw"] = conn_type
                break

            else:
                break
    except Exception:
        pass
    return out


def parse_recent_hashtags_bots(data: bytes, tdf_version: int) -> dict:
    """Parse the RecentHashtagsAndBots LSK payload.

    Format (storage_account.cpp writeRecentHashtagsAndBots):
      quint32 writeCount  + writeCount  * (QString + quint16)  - write hashtags
      quint32 searchCount + searchCount * (QString + quint16)  - search hashtags
      quint32 botsCount   + botsCount   * Serialize::writePeer  - inline bots

    Returns {write_hashtags: [{text, score}], search_hashtags: [...], bots: [...]}.
    """
    results: dict = {"write_hashtags": [], "search_hashtags": [], "bots": []}
    try:
        stream = BytesIO(data)
        write_count = read_uint32(stream)
        search_count = read_uint32(stream)

        for _ in range(write_count):
            tag = read_str(stream)
            score = struct.unpack(">H", stream.read(2))[0]  # quint16
            results["write_hashtags"].append({"text": tag, "score": score})

        for _ in range(search_count):
            tag = read_str(stream)
            score = struct.unpack(">H", stream.read(2))[0]
            results["search_hashtags"].append({"text": tag, "score": score})

        if stream.tell() < len(data):
            bots_count = read_uint32(stream)
            for _ in range(bots_count):
                try:
                    peer = _read_bot_peer(stream, tdf_version)
                    if peer:
                        results["bots"].append(peer)
                except Exception:
                    break
    except Exception:
        pass
    return results


_IN_MEDIA_CACHE_MARKER = "*media_cache*"


def parse_locations(data: bytes, tdf_version: int) -> dict:
    """Parse Locations LSK payload (storage_account.cpp readLocations)."""
    result: dict = {
        "entries": [],
        "aliases": [],
        "downloads_serialized_size": 0,
    }
    try:
        stream = BytesIO(data)
        end_mark = False

        while stream.tell() < len(data) - 16:
            first = read_uint64(stream)
            second = read_uint64(stream)
            legacy_type = read_uint32(stream)
            fname = read_str(stream)
            if tdf_version > 9013:
                read_qt_bytearray(stream)

            modified_ms: int | None = None
            try:
                modified_ms = read_int64(stream)
            except struct.error:
                break

            size = read_uint32(stream)

            if not first and not second and not legacy_type and not fname and not size:
                end_mark = True
                break

            in_cache = fname == _IN_MEDIA_CACHE_MARKER
            result["entries"].append(
                {
                    "media_high": first,
                    "media_low": second,
                    "legacy_type": legacy_type,
                    "in_media_cache": in_cache,
                    "path": None if in_cache else fname,
                    "size": size,
                    "modified_ms": modified_ms,
                }
            )

        if end_mark and stream.tell() < len(data) - 4:
            alias_count = read_uint32(stream)
            for _ in range(alias_count):
                k_first = read_uint64(stream)
                k_second = read_uint64(stream)
                v_first = read_uint64(stream)
                v_second = read_uint64(stream)
                result["aliases"].append(
                    {
                        "from": [k_first, k_second],
                        "to": [v_first, v_second],
                    }
                )

            if stream.tell() < len(data) - 4:
                web_count = read_uint32(stream)
                for _ in range(web_count):
                    read_str(stream)
                    read_uint64(stream)
                    read_int32(stream)

            if stream.tell() < len(data) - 4:
                downloads = read_qt_bytearray(stream)
                result["downloads_serialized_size"] = len(downloads)
    except Exception:
        pass
    return result


def _read_global_settings(tdata: Path) -> dict:
    for name in ("settings", "settings0", "settings1"):
        path = tdata / name
        if not path.exists():
            continue
        try:
            data, _ver = read_tdf(path)
            parsed = parse_user_settings(data)
            if parsed:
                return parsed
        except Exception:
            continue
    return {}


def _empty_account_data(account_name: str, tdata_folder: str) -> dict:
    return {
        "account": account_name,
        "tdata_folder": tdata_folder,
        "mtp_auth": None,
        "drafts": [],
        "recent_stickers": [],
        "faved_stickers": [],
        "saved_gifs": [],
        "installed_sticker_sets": [],
        "featured_sticker_sets": [],
        "user_settings": {},
        "recent_hashtags_bots": {},
        "locations": {},
        "map_entries": [],
    }


def extract_all(tdata: Path, key: bytes) -> list[dict]:
    """
    Extract account data from tdata using the local storage key.

    Returns one dict per account. Output folder name is user_id from mtp_auth,
    or the tdata hex folder id if auth was not found.

    Each dict has keys:
      account               str          - user_id (output directory name)
      tdata_folder          str          - 16-hex tdata subdirectory
      mtp_auth              dict | None
      drafts                list[dict]
      recent_stickers       list[dict]
      faved_stickers        list[dict]
      saved_gifs            list[dict]
      installed_sticker_sets list[dict]
      featured_sticker_sets  list[dict]
      user_settings         dict         - LSK + global domain settings
      recent_hashtags_bots  dict
      locations             dict         - file location index (MediaKey -> paths)
      map_entries           list[dict]
    """
    account_folders = find_account_folders(tdata)
    if not account_folders:
        return []

    global_cfg = _read_global_settings(tdata)

    mtp_by_folder: dict[str, dict] = {}
    for folder, mtp_path in find_mtp_auth_files(tdata, account_folders):
        parsed = parse_mtp_auth_file(mtp_path, key)
        if parsed:
            mtp_by_folder[folder.name] = parsed

    accounts: list[dict] = []

    for folder in account_folders:
        mtp = mtp_by_folder.get(folder.name)
        name = str(mtp["user_id"]) if mtp else folder.name
        acc = _empty_account_data(name, folder.name)
        if global_cfg:
            acc["user_settings"].update(global_cfg)
        if folder.name in mtp_by_folder:
            acc["mtp_auth"] = mtp_by_folder[folder.name]

        map_data = _read_map(folder, key)
        if map_data is None:
            accounts.append(acc)
            continue

        map_tdf_version = 6008002
        try:
            _, map_tdf_version = read_tdf(folder / "maps")
        except Exception:
            pass

        entries = parse_map(map_data)
        acc["map_entries"] = [
            {**e, "file_keys": [f"{k:016x}" for k in e["file_keys"]]} for e in entries
        ]

        for entry in entries:
            lsk_type = entry["lsk_type"]
            file_keys = entry["file_keys"]
            peer_id = entry["peer_id"]

            if lsk_type == LSK["Draft"]:
                raw = read_lsk_file(folder, file_keys[0], key)
                if raw:
                    parsed = parse_draft(raw)
                    if parsed and parsed["text"]:
                        acc["drafts"].append({"peer_id": peer_id, **parsed})

            elif lsk_type == LSK["SavedGifs"]:
                raw = read_lsk_file(folder, file_keys[0], key)
                if raw:
                    acc["saved_gifs"] = parse_saved_gifs(raw)

            elif lsk_type == LSK["StickersKeys"]:
                if len(file_keys) > 0 and file_keys[0]:
                    raw = read_lsk_file(folder, file_keys[0], key)
                    if raw:
                        acc["installed_sticker_sets"] = parse_sticker_sets(raw)
                if len(file_keys) > 1 and file_keys[1]:
                    raw = read_lsk_file(folder, file_keys[1], key)
                    if raw:
                        acc["featured_sticker_sets"] = parse_sticker_sets(raw)
                if len(file_keys) > 2 and file_keys[2]:
                    raw = read_lsk_file(folder, file_keys[2], key)
                    if raw:
                        acc["recent_stickers"] = parse_sticker_list(raw)

            elif lsk_type == LSK["FavedStickers"]:
                raw = read_lsk_file(folder, file_keys[0], key)
                if raw:
                    acc["faved_stickers"] = parse_sticker_list(raw)

            elif lsk_type == LSK["UserSettings"]:
                raw = read_lsk_file(folder, file_keys[0], key)
                if raw:
                    acc["user_settings"].update(parse_user_settings(raw))

            elif lsk_type == LSK["RecentHashtagsAndBots"]:
                raw = read_lsk_file(folder, file_keys[0], key)
                if raw:
                    acc["recent_hashtags_bots"] = parse_recent_hashtags_bots(
                        raw, map_tdf_version
                    )

            elif lsk_type == LSK["Locations"]:
                raw = read_lsk_file(folder, file_keys[0], key)
                if raw:
                    acc["locations"] = parse_locations(raw, map_tdf_version)

        accounts.append(acc)

    return accounts


def save_json(accounts: list[dict], out_dir: Path) -> None:
    """Write one JSON file per section under out_dir/<account_name>/ (skips empty)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    for account in accounts:
        account_name = account["account"]
        account_dir = out_dir / account_name
        account_dir.mkdir(parents=True, exist_ok=True)
        for section, content in account.items():
            if section in ("account", "tdata_folder", "_cache_stats") or not content:
                continue
            dest = account_dir / f"{section}.json"
            with open(dest, "w", encoding="utf-8") as f:
                json.dump(content, f, ensure_ascii=False, indent=2)
