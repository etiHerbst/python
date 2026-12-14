#
import argparse
import getpass
import hashlib
import json
import os
import secrets
import struct
import sys
import tempfile
import time
from pathlib import Path

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"FENC"
VERSION = 1
EXT = ".enc"
HEADER_FMT = ">4sBIIBI16s7s"
HEADER_SIZE = struct.calcsize(HEADER_FMT)
TAG_SIZE = 16

# פרמטרי Argon2id (נשמרים בכותרת, כך שאפשר לשדרג בעתיד)
TIME_COST = 3
MEMORY_KIB = 64 * 1024   # 64 MiB
PARALLELISM = 4
CHUNK_SIZE = 1024 * 1024  # 1 MiB


class DecryptionError(Exception):
    pass


class AuthFailure(DecryptionError):
    """תג GCM נכשל: סיסמה שגויה או קובץ ששונה (אינם ניתנים להבחנה)."""


# ---------------------------------------------------------------- crypto core
def derive_key(password: str, salt: bytes, t: int, m: int, p: int) -> bytes:
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=t,
        memory_cost=m,
        parallelism=p,
        hash_len=32,
        type=Type.ID,
    )


def _nonce(prefix: bytes, counter: int, last: bool) -> bytes:
    return prefix + struct.pack(">IB", counter, 1 if last else 0)


def _encrypt_stream(fin, fout, aead: AESGCM, header: bytes, prefix: bytes, chunk: int):
    """מצפין ומחזיר SHA-256 של הטקסט הגלוי (לאימות מאוחר)."""
    h = hashlib.sha256()
    counter = 0
    buf = fin.read(chunk)
    while True:
        nxt = fin.read(chunk)
        last = not nxt
        h.update(buf)
        fout.write(aead.encrypt(_nonce(prefix, counter, last), buf, header))
        if last:
            break
        buf = nxt
        counter += 1
        if counter >= 2**32 - 1:
            raise OverflowError("הקובץ גדול מדי")
    return h.digest()


def _decrypt_stream(fin, fout, aead: AESGCM, header: bytes, prefix: bytes, chunk: int):
    """מפענח; fout יכול להיות None (אימות בלבד). מחזיר SHA-256 של הטקסט הגלוי."""
    h = hashlib.sha256()
    counter = 0
    size = chunk + TAG_SIZE
    buf = fin.read(size)
    if len(buf) < TAG_SIZE:
        raise DecryptionError("קובץ פגום או קטוע")
    while True:
        nxt = fin.read(size)
        last = not nxt
        try:
            plain = aead.decrypt(_nonce(prefix, counter, last), buf, header)
        except InvalidTag:
            raise AuthFailure("סיסמה שגויה, או שהקובץ שונה/פגום") from None
        h.update(plain)
        if fout:
            fout.write(plain)
        if last:
            break
        buf = nxt
        counter += 1
    return h.digest()


# --------------------------------------------------------------- file helpers
def secure_delete(path: Path):
    """מחיקה מיטבית: דריסה בבייטים אקראיים ואז מחיקה.
    אזהרה: ב-SSD / מערכות קבצים עם COW / גיבויים - אין ערובה למחיקה בלתי הפיכה.
    הגנה אמיתית: הצפנת הדיסק כולו (BitLocker / LUKS / FileVault)."""
    try:
        size = path.stat().st_size
        with open(path, "r+b", buffering=0) as f:
            remaining = size
            while remaining > 0:
                n = min(remaining, CHUNK_SIZE)
                f.write(secrets.token_bytes(n))
                remaining -= n
            f.flush()
            os.fsync(f.fileno())
    except OSError:
        pass
    path.unlink()


def encrypt_file(src: Path, password: str, keep: bool = False) -> Path:
    dst = src.with_name(src.name + EXT)
    if dst.exists():
        raise FileExistsError(f"{dst} כבר קיים")

    salt = secrets.token_bytes(16)
    prefix = secrets.token_bytes(7)
    header = struct.pack(HEADER_FMT, MAGIC, VERSION, TIME_COST, MEMORY_KIB,
                         PARALLELISM, CHUNK_SIZE, salt, prefix)
    key = derive_key(password, salt, TIME_COST, MEMORY_KIB, PARALLELISM)
    aead = AESGCM(key)

    fd, tmp_name = tempfile.mkstemp(dir=src.parent, suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fout, open(src, "rb") as fin:
            fout.write(header)
            plain_hash = _encrypt_stream(fin, fout, aead, header, prefix, CHUNK_SIZE)
            fout.flush()
            os.fsync(fout.fileno())

        # אימות: פענוח מלא של הקובץ שנכתב והשוואת hash למקור
        with open(tmp, "rb") as fv:
            fv.seek(HEADER_SIZE)
            check = _decrypt_stream(fv, None, aead, header, prefix, CHUNK_SIZE)
        if check != plain_hash:
            raise DecryptionError("אימות ההצפנה נכשל - המקור לא נמחק")

        os.replace(tmp, dst)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise

    if not keep:
        secure_delete(src)
    return dst


def decrypt_file(src: Path, password: str, keep: bool = False) -> Path:
    if src.suffix != EXT:
        raise ValueError(f"{src} אינו קובץ {EXT}")
    dst = src.with_suffix("")
    if dst.exists():
        raise FileExistsError(f"{dst} כבר קיים")

    with open(src, "rb") as fin:
        header = fin.read(HEADER_SIZE)
        if len(header) < HEADER_SIZE:
            raise DecryptionError("כותרת פגומה")
        magic, ver, t, m, p, chunk, salt, prefix = struct.unpack(HEADER_FMT, header)
        if magic != MAGIC or ver != VERSION:
            raise DecryptionError("פורמט קובץ לא נתמך")
        if not (1 <= chunk <= 64 * 1024 * 1024):
            raise DecryptionError("כותרת פגומה")

        key = derive_key(password, salt, t, m, p)
        aead = AESGCM(key)

        fd, tmp_name = tempfile.mkstemp(dir=src.parent, suffix=".tmp")
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as fout:
                _decrypt_stream(fin, fout, aead, header, prefix, chunk)
                fout.flush()
                os.fsync(fout.fileno())
            os.replace(tmp, dst)  # רק לאחר אימות מלא
        except Exception:
            secure_delete(tmp) if tmp.exists() else None
            raise

    if not keep:
        src.unlink()
    return dst


# ------------------------------------------------------- הגבלת ניסיונות
STATE_FILE = Path.home() / ".filecrypt_state.json"
BASE_DELAY = 2            # שניות אחרי כשלון ראשון; מוכפל בכל כשלון
MAX_DELAY = 15 * 60       # תקרת השהיה: 15 דקות
MAX_SESSION_ATTEMPTS = 3  # ניסיונות בהרצה אחת לפני יציאה


def delay_for(failures: int) -> int:
    return min(MAX_DELAY, BASE_DELAY * 2 ** (min(failures, 20) - 1))


def _load_state() -> dict:
    try:
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _save_state(d: dict):
    tmp = STATE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(d), encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, STATE_FILE)


def state_key(path: Path) -> str:
    return hashlib.sha256(str(path.resolve()).encode("utf-8")).hexdigest()[:32]


def lock_remaining(key: str) -> float:
    return max(0.0, _load_state().get(key, {}).get("locked_until", 0) - time.time())


def record_failure(key: str) -> int:
    d = _load_state()
    e = d.get(key, {"failures": 0})
    e["failures"] += 1
    e["locked_until"] = time.time() + delay_for(e["failures"])
    d[key] = e
    _save_state(d)
    return e["failures"]


def reset_failures(key: str):
    d = _load_state()
    if d.pop(key, None) is not None:
        _save_state(d)


def fmt_wait(sec: float) -> str:
    sec = int(sec + 0.999)
    m, s = divmod(sec, 60)
    return f"{m} דקות ו-{s} שניות" if m else f"{s} שניות"


# ------------------------------------------------------------------------ CLI
def iter_targets(path: Path, decrypt: bool):
    if path.is_file():
        yield path
        return
    for p in sorted(path.rglob("*")):
        if p.is_file() and not p.is_symlink():
            if decrypt and p.suffix == EXT:
                yield p
            elif not decrypt and p.suffix != EXT:
                yield p


def ask_password_for_decrypt(path: Path, probe: Path, keep: bool):
    """מבקש סיסמה עם השהיה מדורגת. הקובץ הראשון משמש לבדיקת הסיסמה
    (ניסיון אחד = הקלדה אחת, גם בתיקייה עם קבצים רבים). מחזיר את הסיסמה התקינה."""
    key = state_key(path)
    wait = lock_remaining(key)
    if wait > 0:
        sys.exit(f"הפענוח נעול עוד {fmt_wait(wait)} עקב ניסיונות כושלים.")

    for _ in range(MAX_SESSION_ATTEMPTS):
        pw = getpass.getpass("סיסמת Master: ")
        if not pw:
            sys.exit("סיסמה ריקה אינה מותרת")
        try:
            out = decrypt_file(probe, pw, keep)
        except AuthFailure:
            n = record_failure(key)
            delay = delay_for(n)
            print(f"סיסמה שגויה (כשלון מס' {n}). ניסיון הבא בעוד {fmt_wait(delay)}.",
                  file=sys.stderr)
            time.sleep(delay)
            continue
        except Exception as e:  # שגיאה שאינה קשורה לסיסמה - לא נספרת
            sys.exit(f"[FAIL] {probe}: {e}")
        reset_failures(key)
        print(f"[OK]   {probe} -> {out.name}")
        return pw
    sys.exit("יותר מדי ניסיונות כושלים. נסי שוב מאוחר יותר.")


def main():
    ap = argparse.ArgumentParser(description="הצפנה/פענוח קבצים ותיקיות")
    ap.add_argument("mode", choices=["encrypt", "decrypt"])
    ap.add_argument("path", type=Path)
    ap.add_argument("--keep", action="store_true", help="אל תמחק את קובץ המקור")
    args = ap.parse_args()

    if not args.path.exists():
        sys.exit(f"לא נמצא: {args.path}")

    targets = list(iter_targets(args.path, args.mode == "decrypt"))
    if not targets:
        sys.exit("לא נמצאו קבצים לעיבוד")

    ok = fail = 0
    if args.mode == "encrypt":
        pw = getpass.getpass("סיסמת Master: ")
        if not pw:
            sys.exit("סיסמה ריקה אינה מותרת")
        if getpass.getpass("אימות סיסמה: ") != pw:
            sys.exit("הסיסמאות אינן זהות")
    else:
        pw = ask_password_for_decrypt(args.path, targets[0], args.keep)
        ok = 1
        targets = targets[1:]

    for f in targets:
        try:
            if args.mode == "encrypt":
                out = encrypt_file(f, pw, args.keep)
            else:
                out = decrypt_file(f, pw, args.keep)
            print(f"[OK]   {f} -> {out.name}")
            ok += 1
        except Exception as e:
            print(f"[FAIL] {f}: {e}", file=sys.stderr)
            fail += 1
    print(f"\nהסתיים: {ok} הצליחו, {fail} נכשלו")
    if args.mode == "encrypt" and not args.keep:
        print("שימו לב: מחיקה רגילה אינה בלתי הפיכה ב-SSD. מומלץ גם להצפין את הדיסק.")
    sys.exit(1 if fail else 0)


if __name__ == "__main__":
    main()
