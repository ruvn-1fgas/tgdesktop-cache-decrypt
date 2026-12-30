import gzip
import os
import struct
from hashlib import md5, pbkdf2_hmac, sha1, sha256, sha512
from io import BytesIO
from pathlib import Path

import filetype
import tgcrypto
from Crypto.Cipher import AES
from PIL import Image, UnidentifiedImageError

from settings import BLOCK_SIZE, HEADER_PARTS_SIZES

_PIL_FORMAT_TO_EXT = {
    "JPEG": ".jpg",
    "JPG": ".jpg",
    "PNG": ".png",
    "GIF": ".gif",
    "WEBP": ".webp",
    "BMP": ".bmp",
    "TIFF": ".tiff",
    "TIF": ".tif",
    "ICO": ".ico",
    "MPO": ".mpo",
    "JP2": ".jp2",
    "JPEG2000": ".jp2",
    "PCX": ".pcx",
    "TGA": ".tga",
}

_TDEF_FORMAT_BYTE_TO_EXT: dict[int, str] = {}

_PARTIAL_PREFIX = b"partial:"


def telegram_cache_plaintext(data: bytes) -> bytes:
    if data.startswith(_PARTIAL_PREFIX):
        return data[len(_PARTIAL_PREFIX) :]
    return data


def _gzip_stream_complete(data: bytes) -> bool:
    if len(data) < 10 or data[:2] != b"\x1f\x8b":
        return False
    if len(data) > 8 * 1024 * 1024:
        return True
    try:
        gzip.decompress(data)
        return True
    except EOFError:
        return False
    except OSError:
        return False


def read_tdf(file: Path) -> tuple[bytes, int]:
    file_ = open(file, "rb")

    magic = struct.unpack("4s", file_.read(4))[0]
    assert magic == b"TDF$", f"Wrong magic: {magic}"

    version = struct.unpack("<i", file_.read(4))[0]
    data = file_.read()

    file_.close()

    md5_sum = data[-16:]
    data = data[:-16]
    md5_buffer = (
        data + struct.pack("<i", len(data)) + struct.pack("<i", version) + magic
    )
    md5_verify = md5(md5_buffer).digest()
    assert md5_verify == md5_sum, "MD5 doesn't match"
    return data, version


def read_qt_bytearray(stream: BytesIO) -> bytes:
    size = struct.unpack(">I", stream.read(4))[0]
    if size == 0xFFFFFFFF:
        return b""
    return stream.read(size)


def read_uint32(stream: BytesIO) -> int:
    return struct.unpack(">I", stream.read(4))[0]


def read_int32(stream: BytesIO) -> int:
    return struct.unpack(">i", stream.read(4))[0]


def read_uint64(stream: BytesIO) -> int:
    return struct.unpack(">Q", stream.read(8))[0]


def read_int64(stream: BytesIO) -> int:
    return struct.unpack(">q", stream.read(8))[0]


def read_str(stream: BytesIO) -> str:
    """Read a Qt QString: big-endian uint32 byte length + UTF-16-BE data.
    Returns empty string for null/empty strings."""
    size = struct.unpack(">I", stream.read(4))[0]
    if size == 0xFFFFFFFF or size == 0:
        return ""
    return stream.read(size).decode("utf-16-be", errors="replace")


def read_steams(data: bytes) -> list[bytes]:
    result = []
    stream = BytesIO(data)

    while stream.tell() < len(data):
        arr = read_qt_bytearray(stream)
        if not arr:
            break
        result.append(arr)

    return result


# Telegram Desktop 7.3+ appends a KD2 trailer blob after the three legacy
# key_datas fields. Magic is stored big-endian as 0x4B443200 ("KD2\\0").
_KEY_DATA_MAGIC = 0x4B443200
_KEY_DATA_FORMAT_VERSION = 2


def read_key_data(data: bytes) -> tuple[bytes, bytes, bytes]:
    """Parse key_datas payload into salt, encrypted local key, encrypted info.

    Legacy files contain exactly three Qt blobs. Current files add a fourth
    trailer blob (magic, format version, committed generation, wrap count).
    With no local passcode the open wrap is still the second blob and is
    unwrapped with the empty-passcode PBKDF2 key, same as before.
    """
    blobs: list[bytes] = []
    stream = BytesIO(data)
    while stream.tell() < len(data):
        blobs.append(read_qt_bytearray(stream))
        if len(blobs) > 4:
            break

    if len(blobs) < 3:
        raise ValueError(
            f"key_datas has {len(blobs)} blob(s), expected at least 3"
        )

    salt, key_encrypted, info_encrypted = blobs[0], blobs[1], blobs[2]

    if len(blobs) == 3:
        return salt, key_encrypted, info_encrypted
    if len(blobs) > 4:
        raise ValueError(
            f"key_datas has {len(blobs)} blobs, expected 3 or 4"
        )

    trailer = blobs[3]
    inner = BytesIO(trailer)
    magic = read_uint32(inner)
    format_version = read_uint32(inner)
    _committed = read_uint32(inner)
    wrap_count = read_uint32(inner)

    if magic != _KEY_DATA_MAGIC:
        raise ValueError(f"key_datas trailer magic mismatch: {magic:#x}")
    if format_version > _KEY_DATA_FORMAT_VERSION:
        raise ValueError(
            f"unsupported key_datas format version {format_version}"
        )
    if wrap_count:
        raise RuntimeError(
            "Telegram Desktop local passcode is enabled; "
            "this tool opens key_datas only when no passcode wrap is present"
        )
    if not key_encrypted:
        raise RuntimeError(
            "key_datas open wrap is empty; a local passcode is required"
        )

    return salt, key_encrypted, info_encrypted


def aes_decrypt_local(src: bytes, auth_key: bytes, key128: bytes) -> bytes:
    x = 8
    data_a = key128 + auth_key[x : x + 32]
    sha1_a = sha1(data_a).digest()
    data_b = auth_key[x + 32 : x + 48] + key128 + auth_key[x + 48 : x + 64]
    sha1_b = sha1(data_b).digest()
    data_c = auth_key[x + 64 : x + 96] + key128
    sha1_c = sha1(data_c).digest()
    data_d = key128 + auth_key[x + 96 : x + 128]
    sha1_d = sha1(data_d).digest()

    key = sha1_a[:8] + sha1_b[8:20] + sha1_c[4:16]
    iv = sha1_a[8:20] + sha1_b[:8] + sha1_c[16:20] + sha1_d[:8]
    aes_key = key[:32]
    aes_iv = iv[:32]

    dst = tgcrypto.ige256_decrypt(src, aes_key, aes_iv)
    return dst


def decrypt_local(encrypted: bytes, key: bytes) -> dict:
    decrypted = aes_decrypt_local(encrypted[16:], key, encrypted[:16])
    data_len = struct.unpack("<i", decrypted[:4])[0]

    data = decrypted[4 : 4 + data_len]
    stream = BytesIO(data)

    return {"data": data, "stream": stream, "full_decrypted": decrypted}


def get_local_key(salt: bytes) -> bytes:
    m = sha512(salt)
    m.update(b"")
    m.update(salt)
    k_hash = m.digest()
    return pbkdf2_hmac("sha512", k_hash, salt, 1, dklen=256)


def decrypt_key(encrypted_key: bytes, local_key: bytes) -> bytes:
    key = decrypt_local(encrypted_key, local_key)
    return key["stream"].read(256)


def read_part(data: bytes, start: int, size: int) -> tuple[bytes, int]:
    part = data[start : start + size]
    start += size
    return part, start


def _extension_by_magic_legacy(data: bytes, src_path: str) -> str:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    if (
        data.startswith(b"\xff\xd8\xff")
        or (len(data) >= 10 and data[6:10] in (b"JFIF", b"Exif"))
        or b"JFIF" in data[:100]
    ):
        return ".jpg"
    if b"WEBP" in data[:100]:
        return ".webp"
    if data.startswith(b"GIF87a") or data.startswith(b"GIF89a"):
        return ".gif"
    if len(data) >= 8 and data[4:8] == b"ftyp":
        return ".mp4"
    return Path(src_path).suffix


def get_extension(
    data: bytes, src_path: str, tdef_format_byte: int | None = None
) -> str:
    data = telegram_cache_plaintext(data)

    if tdef_format_byte is not None:
        hinted = _TDEF_FORMAT_BYTE_TO_EXT.get(tdef_format_byte)
        if hinted:
            return hinted

    if data:
        try:
            with Image.open(BytesIO(data)) as im:
                fmt = im.format
            if fmt:
                ext = _PIL_FORMAT_TO_EXT.get(fmt)
                if ext:
                    return ext
                return f".{fmt.lower()}"
        except (UnidentifiedImageError, OSError, ValueError):
            pass

        kind = filetype.guess(data)

        if kind is not None and kind.extension:
            ext = f".{kind.extension}"
            if ext == ".gz" and not _gzip_stream_complete(data):
                return ".gz.incomplete"
            return ext

    return _extension_by_magic_legacy(data, src_path)


def decrypt_tdef_payload(src_file: Path, key: bytes) -> bytes | None:
    """Decrypt a TDEF cache/binlog file and return raw payload bytes."""
    try:
        file_size = os.stat(src_file).st_size
        content = open(src_file, "rb").read()

        header, start = read_part(content, 0, HEADER_PARTS_SIZES["HEADER_SIZE"])
        if header != b"TDEF":
            return None

        salt, start = read_part(content, start, HEADER_PARTS_SIZES["SALT_SIZE"])
        read_part(content, start, HEADER_PARTS_SIZES["FORMAT_SIZE"])
        start += HEADER_PARTS_SIZES["FORMAT_SIZE"]
        start += HEADER_PARTS_SIZES["RESERVED1_SIZE"]
        start += HEADER_PARTS_SIZES["RESERVED2_SIZE"]
        start += HEADER_PARTS_SIZES["APP_VER_SIZE"]
        start += HEADER_PARTS_SIZES["CHECK_SUM_SIZE"]

        m = sha256(key[:128])
        m.update(salt[:32])
        derived_key = m.digest()

        m = sha256(key[128:])
        m.update(salt[32:64])
        iv = m.digest()

        data_size = file_size - 4 - 112 - 16
        if data_size <= 0 or data_size % BLOCK_SIZE != 0:
            return None

        encrypted_data = content[start : start + data_size]
        iiv = bytearray(iv[:16])
        iiv[15] = (iiv[15] + 3) % 256

        cipher = AES.new(derived_key, AES.MODE_CTR, initial_value=bytes(iiv), nonce=b"")
        return telegram_cache_plaintext(cipher.decrypt(encrypted_data))
    except Exception:
        return None


def decrypt(src_file: Path, dest_file: Path, key: bytes):
    try:
        content = open(src_file, "rb").read()
        if content[:4] != b"TDEF":
            return

        format_off = HEADER_PARTS_SIZES["HEADER_SIZE"] + HEADER_PARTS_SIZES["SALT_SIZE"]
        format_byte = content[format_off] if len(content) > format_off else None

        decrypted_data = decrypt_tdef_payload(src_file, key)
        if decrypted_data is None:
            return

        dest_file_with_ext = dest_file.with_suffix(
            get_extension(
                decrypted_data,
                str(src_file),
                tdef_format_byte=format_byte,
            )
        )

        dest_file_with_ext.parent.mkdir(parents=True, exist_ok=True)

        with open(dest_file_with_ext, "wb") as f:
            f.write(decrypted_data)

    except Exception:
        pass
