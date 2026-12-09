#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""messenger.py — чат через общую папку. Данные: папка messenger рядом со скриптом."""
import argparse, base64, contextlib, copy, getpass, hashlib, hmac, importlib, json, os, re
import secrets, shutil, site, subprocess, sys, threading, time, uuid, webbrowser
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, urlsplit, quote
import urllib.request

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))


def ensure_cryptography():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa
        return
    except Exception:
        pass
    print("[*] cryptography не найден — устанавливаю автоматически…")
    wheels = os.path.join(SCRIPT_DIR, "wheels")
    base = [sys.executable, "-m", "pip", "install", "--no-warn-script-location"]
    attempts = []
    if os.path.isdir(wheels):
        attempts.append(base + ["--no-index", "--find-links", wheels, "--user", "cryptography"])
    attempts.append(base + ["--user", "cryptography"])
    attempts.append(base + ["cryptography"])
    for cmd in attempts:
        try:
            subprocess.run(cmd, timeout=600, check=True)
        except Exception as e:
            print(f"    не вышло ({e.__class__.__name__}), пробую другой способ…")
            continue
        importlib.invalidate_caches()
        try:
            us = site.getusersitepackages()
            if isinstance(us, str) and us not in sys.path and os.path.isdir(us):
                sys.path.append(us)
        except Exception:
            pass
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa
            print("[*] cryptography установлен")
            return
        except Exception:
            continue
    print("[!] Не удалось установить cryptography автоматически.")
    print("    1) python -m pip install --user cryptography")
    print("    2) .whl (cryptography, cffi, pycparser) в папку 'wheels' рядом со скриптом")
    sys.exit(1)


ensure_cryptography()
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

APP_VERSION = "1.7.0"
DEFAULT_DIR = os.path.join(SCRIPT_DIR, "messenger")
DEFAULT_PORT = 8000
MAX_PINS = 5
MAX_MSG = 4000
MAX_UPLOAD_BYTES = 25 * 1024 * 1024
MAX_CHUNKED_BYTES = 512 * 1024 * 1024
CHUNK_SIZE = 4 * 1024 * 1024
STREAM_CHUNK = 1024 * 1024
SESSION_TTL = 7 * 86400
PBKDF2_ITERS = 200_000
LONGPOLL_SEC = 25
UNDELETE_SEC = 120
IMG_EXT = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp")
IMG_MIME = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
            ".gif": "image/gif", ".webp": "image/webp", ".bmp": "image/bmp"}
VIDEO_EXT = (".mp4", ".webm", ".ogv")
AUDIO_EXT = (".mp3", ".ogg", ".wav", ".m4a")
MEDIA_MIME = {".mp4": "video/mp4", ".webm": "video/webm", ".ogv": "video/ogg",
              ".mp3": "audio/mpeg", ".ogg": "audio/ogg", ".wav": "audio/wav", ".m4a": "audio/mp4"}
TEXT_EXT = {".txt", ".log", ".csv", ".tsv", ".json", ".md", ".py", ".js", ".ts", ".jsx", ".tsx",
            ".html", ".htm", ".css", ".scss", ".xml", ".yml", ".yaml", ".ini", ".cfg", ".conf",
            ".sql", ".sh", ".bat", ".cmd", ".ps1", ".c", ".h", ".cpp", ".hpp", ".cs", ".java",
            ".php", ".rb", ".go", ".rs", ".kt", ".swift", ".diff", ".patch", ".srt", ".vtt"}
CEMOJI_RE = re.compile(r"^:([A-Za-z0-9_\-]{1,32}):$")
ROOM_NAME_RE = re.compile(r"[A-Za-z0-9_.@-]{2,60}")
USER_NAME_RE = re.compile(r"[A-Za-z0-9_.-]{3,32}")
MENTION_RE = re.compile(r"@([A-Za-z0-9_.-]{3,32})")
TAG_RE = re.compile(r"#([A-Za-zА-Яа-яЁё0-9_\-]{2,32})")
URL_RE = re.compile(r"https?://[^\s<>\"']+")
COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
ICON_RE = re.compile(r"^[a-z]{1,20}$")

ARGS = None; SHARED_DIR = None; LOG_PATH = None; LOCK_FILE = None; SECRET = None
CACHE_LOCK = threading.RLock()
JSON_CACHE = {}; ROOM_CACHE = {}; ARCH_CACHE = {}
LAST_TOUCH = {}; LOGIN_FAILS = {}
UPDATE_CACHE = {"ts": 0, "data": None}
LINK_PREVIEW_CACHE = {}

def now_iso(): return datetime.now().isoformat(timespec="seconds")


def log(msg):
    line = f"[{now_iso()}] {msg}"
    print(line)
    try:
        if LOG_PATH and os.path.exists(LOG_PATH) and os.path.getsize(LOG_PATH) > 1_000_000:
            os.replace(LOG_PATH, LOG_PATH + ".1")
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


def safe_name(s, maxlen=80): return re.sub(r"[^A-Za-z0-9_.@-]", "_", s or "")[:maxlen]


def clean_text(s):
    s = (s or "").replace("\r\n", "\n").replace("\r", "\n")
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", s)


def sanitize_filename(s):
    s = re.split(r"[\\/]", s or "")[-1]
    return clean_text(s).strip()[:120] or "file"


def sniff_image(d):
    if d.startswith(b"\x89PNG\r\n\x1a\n"): return ".png"
    if d.startswith(b"\xff\xd8\xff"): return ".jpg"
    if d[:6] in (b"GIF87a", b"GIF89a"): return ".gif"
    if d[:4] == b"RIFF" and d[8:12] == b"WEBP": return ".webp"
    if d.startswith(b"BM"): return ".bmp"
    return None


def media_kind(data, filename):
    if sniff_image(data): return "image"
    ext = os.path.splitext(filename or "")[1].lower()
    if ext in VIDEO_EXT: return "video"
    if ext in AUDIO_EXT: return "audio"
    return "file"


def kind_label(t):
    return {"sticker": "[стикер]", "image": "[фото]", "file": "[файл]",
            "video": "[видео]", "audio": "[аудио]", "poll": "[опрос]"}.get(t, "")


def detect_tags(text):
    s = re.sub(r"```[\s\S]*?```", " ", text or "")
    s = re.sub(r"`[^`\n]*`", " ", s)
    out = []
    for t in TAG_RE.findall(s):
        t = t.lower()
        if t not in out: out.append(t)
    return out[:12]


def ensure_dirs():
    for sub in ("rooms", "presence", "typing", "files", "files/.parts", "archive", "accounts",
                "sessions", "avatars", "stickers", "custom_emoji", "update", "backup"):
        os.makedirs(os.path.join(SHARED_DIR, sub), exist_ok=True)


def room_file(room): return os.path.join(SHARED_DIR, "rooms", f"{safe_name(room) or 'general'}.json")
def meta_file(room): return os.path.join(SHARED_DIR, "rooms", f"{safe_name(room) or 'general'}.meta.json")
def stickers_dir(): return os.path.join(SHARED_DIR, "stickers")
def cemoji_dir(): return os.path.join(SHARED_DIR, "custom_emoji")
def avatars_dir(): return os.path.join(SHARED_DIR, "avatars")
def parts_dir(uid): return os.path.join(SHARED_DIR, "files", ".parts", safe_name(uid, 40))
def previews_file(): return os.path.join(SHARED_DIR, "previews.json")


def _acquire(timeout=20.0, stale_after=90.0):
    start = time.time()
    while time.time() - start < timeout:
        try:
            fd = os.open(LOCK_FILE, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            try: os.write(fd, f"{os.getpid()} {time.time()}".encode())
            finally: os.close(fd)
            return True
        except FileExistsError:
            try:
                if time.time() - os.path.getmtime(LOCK_FILE) > stale_after:
                    os.remove(LOCK_FILE); continue
            except Exception: pass
            time.sleep(0.05)
        except Exception:
            time.sleep(0.1)
    return False


def _release():
    try: os.remove(LOCK_FILE)
    except Exception: pass


@contextlib.contextmanager
def file_lock():
    ok = _acquire()
    try: yield ok
    finally:
        if ok: _release()


def _safe_replace(tmp, target, tries=25):
    delay = 0.03; last = None
    for _ in range(tries):
        try:
            os.replace(tmp, target); return
        except Exception as e:
            last = e; time.sleep(delay); delay = min(delay * 1.4, 0.5)
    if last: raise last


def _stat_key(p):
    try:
        st = os.stat(p); return (st.st_mtime_ns, st.st_size)
    except OSError: return None


def _put_bytes(path, data):
    tmp = path + f".tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}"
    with open(tmp, "wb") as f: f.write(data)
    _safe_replace(tmp, path)


def init_crypto(secret):
    global SECRET
    SECRET = hashlib.pbkdf2_hmac("sha256", secret.encode(), b"messenger-v2", PBKDF2_ITERS) if secret else None


def _encrypt(data):
    if not SECRET: return data
    nonce = os.urandom(12)
    return b"ENC1" + nonce + AESGCM(SECRET).encrypt(nonce, data, None)


def _decrypt(data):
    if data.startswith(b"ENC1"):
        if not SECRET: raise ValueError("файл зашифрован: запустите с тем же --secret")
        return AESGCM(SECRET).decrypt(data[4:16], data[16:], None)
    return data


def _write_blob(path, data): _put_bytes(path, _encrypt(data))


def _stream_encrypt_file(src, dst):
    total = os.path.getsize(src)
    nonce = os.urandom(8)
    a = AESGCM(SECRET)
    with open(src, "rb") as s, open(dst, "wb") as d:
        d.write(b"ENC2" + nonce + total.to_bytes(8, "big") + STREAM_CHUNK.to_bytes(4, "big"))
        i = 0
        while True:
            buf = s.read(STREAM_CHUNK)
            if not buf: break
            d.write(a.encrypt(nonce + i.to_bytes(4, "big"), buf, None))
            i += 1


def _blob_size(path):
    sz = os.path.getsize(path)
    with open(path, "rb") as f: head = f.read(24)
    if head[:4] == b"ENC2": return int.from_bytes(head[12:20], "big")
    if head[:4] == b"ENC1": return max(0, sz - 20)
    return sz


def _blob_range(path, start, end):
    with open(path, "rb") as f:
        head = f.read(4)
        if head == b"ENC2":
            if not SECRET: raise ValueError("файл зашифрован: нужен --secret")
            f.seek(0); hdr = f.read(24)
            nonce = hdr[4:12]; total = int.from_bytes(hdr[12:20], "big")
            C = int.from_bytes(hdr[20:24], "big")
            start = max(0, start); end = min(end, total - 1)
            if total == 0 or start > end: return b""
            a = AESGCM(SECRET); out = bytearray()
            for i in range(start // C, end // C + 1):
                plen = min(C, total - i * C)
                f.seek(24 + i * (C + 16))
                pt = a.decrypt(nonce + i.to_bytes(4, "big"), f.read(plen + 16), None)
                lo = max(0, start - i * C); hi = min(plen - 1, end - i * C)
                out += pt[lo:hi + 1]
            return bytes(out)
        f.seek(0)
        if head == b"ENC1":
            return _decrypt(f.read())[max(0, start):end + 1]
        f.seek(max(0, start))
        return f.read(max(0, end - start + 1))


def _read_blob(path):
    return _blob_range(path, 0, max(0, _blob_size(path) - 1))


def cached_json(path, default=None):
    with CACHE_LOCK:
        key = _stat_key(path)
        if key is None:
            JSON_CACHE.pop(path, None); return copy.deepcopy(default)
        c = JSON_CACHE.get(path)
        if c and c["key"] == key: return copy.deepcopy(c["obj"])
    try:
        with open(path, "r", encoding="utf-8") as f: obj = json.load(f)
    except Exception:
        return copy.deepcopy(default)
    with CACHE_LOCK:
        if _stat_key(path) == key: JSON_CACHE[path] = {"key": key, "obj": obj}
    return copy.deepcopy(obj)


def put_json(path, obj):
    _put_bytes(path, json.dumps(obj, ensure_ascii=False).encode("utf-8"))
    with CACHE_LOCK:
        key = _stat_key(path)
        if key: JSON_CACHE[path] = {"key": key, "obj": copy.deepcopy(obj)}
        else: JSON_CACHE.pop(path, None)


def drop_cache(path):
    with CACHE_LOCK:
        JSON_CACHE.pop(path, None); ROOM_CACHE.pop(path, None); ARCH_CACHE.pop(path, None)


def _pw_hash(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    return salt, hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERS)


def account_path(u): return os.path.join(SHARED_DIR, "accounts", f"{safe_name((u or '').lower(), 40)}.json")


def load_account(u):
    if not u: return None
    acc = cached_json(account_path(u), None)
    return acc if isinstance(acc, dict) and acc.get("username") else None


def save_account(acc): put_json(account_path(acc["username"]), acc)


def canonical(name):
    name = (name or "").strip().lstrip("@")
    acc = load_account(name)
    return acc["username"] if acc else name


def display_of(u):
    acc = load_account(u)
    return (acc or {}).get("display") or u


def avatar_path(u):
    base = safe_name((u or "").lower(), 40)
    for ext in IMG_EXT:
        p = os.path.join(avatars_dir(), base + ext)
        if os.path.exists(p): return p
    return None


def default_privacy():
    return {"dm": "all", "last_seen": "all", "invisible": False, "dnd": False}


def get_privacy(acc):
    p = dict((acc or {}).get("privacy") or {})
    for k, v in default_privacy().items(): p.setdefault(k, v)
    return p


def blocked_list(acc): return list((acc or {}).get("blocked") or [])
def get_folders(acc): return list((acc or {}).get("folders") or [])


def save_folders(username, folders):
    with file_lock() as ok:
        if not ok: return None, "хранилище занято, повторите"
        acc = load_account(username)
        if not acc: return None, "нет аккаунта"
        clean = []
        for f in (folders or [])[:30]:
            if not isinstance(f, dict): continue
            name = clean_text(str(f.get("name") or "")).strip()[:40]
            if not name: continue
            rooms = [safe_name(str(r), 60) for r in (f.get("rooms") or []) if r][:200]
            clean.append({"id": str(f.get("id") or uuid.uuid4().hex[:8])[:16], "name": name,
                          "rooms": rooms, "collapsed": bool(f.get("collapsed"))})
        acc["folders"] = clean
        save_account(acc)
    return clean, None


def can_see_last_seen(viewer, target_acc):
    if not target_acc: return False
    if target_acc["username"] == viewer: return True
    p = get_privacy(target_acc)
    if p["invisible"]: return False
    return p["last_seen"] == "all"


def shares_private_room(a, b):
    for room in iter_rooms():
        meta = load_meta(room)
        if meta["type"] == "dm":
            du = meta.get("dm_users") or []
            if a in du and b in du: return True
        else:
            mem = meta.get("members")
            if mem is not None and a in mem and b in mem: return True
    return False


def dm_allowed(viewer, target_acc):
    if not target_acc: return False, "такого юзернейма нет"
    t = target_acc["username"]
    if t in blocked_list(load_account(viewer)): return False, "вы заблокировали этого пользователя"
    if viewer in blocked_list(target_acc): return False, "пользователь ограничил приём сообщений"
    p = get_privacy(target_acc)
    if p["dm"] == "nobody": return False, "пользователь отключил личные сообщения"
    if p["dm"] == "known" and not shares_private_room(viewer, t):
        return False, "пользователь принимает ЛС только из общих комнат"
    return True, None


def register(username, password, display_name=None):
    username = (username or "").strip()
    if not USER_NAME_RE.fullmatch(username): return None, "юзернейм: 3–32 символа, буквы/цифры/._-"
    if len(password or "") < 6: return None, "пароль минимум 6 символов"
    with file_lock() as ok:
        if not ok: return None, "хранилище занято, повторите"
        if load_account(username): return None, "такой юзернейм уже есть"
        salt, dk = _pw_hash(password)
        acc = {"username": username, "display": clean_text(display_name or "").strip()[:60] or username,
               "status": "", "salt": base64.b64encode(salt).decode(), "hash": base64.b64encode(dk).decode(),
               "created": now_iso(), "privacy": default_privacy(), "blocked": [], "folders": []}
        save_account(acc)
    return acc, None


def verify(username, password):
    acc = load_account(username)
    if not acc: return None
    try:
        salt = base64.b64decode(acc["salt"]); expect = base64.b64decode(acc["hash"])
    except Exception: return None
    _, dk = _pw_hash(password or "", salt)
    return acc if hmac.compare_digest(dk, expect) else None


def change_password(username, old_pw, new_pw):
    with file_lock() as ok:
        if not ok: return False, "хранилище занято, повторите"
        acc = load_account(username)
        if not acc: return False, "нет аккаунта"
        salt = base64.b64decode(acc["salt"]); expect = base64.b64decode(acc["hash"])
        _, dk = _pw_hash(old_pw or "", salt)
        if not hmac.compare_digest(dk, expect): return False, "неверный старый пароль"
        if len(new_pw or "") < 6: return False, "новый пароль минимум 6 символов"
        s2, d2 = _pw_hash(new_pw)
        acc["salt"] = base64.b64encode(s2).decode(); acc["hash"] = base64.b64encode(d2).decode()
        save_account(acc)
    return True, None


def save_profile(username, display=None, avatar_bytes=None, status=None):
    with file_lock() as ok:
        if not ok: return None, "хранилище занято, повторите"
        acc = load_account(username)
        if not acc: return None, "нет аккаунта"
        if display is not None: acc["display"] = clean_text(display).strip()[:60] or username
        if status is not None: acc["status"] = clean_text(status).strip()[:80]
        if avatar_bytes:
            ext = sniff_image(avatar_bytes)
            if not ext: return None, "аватар: нужен PNG/JPEG/GIF/WebP/BMP"
            base = safe_name(username.lower(), 40)
            for e in IMG_EXT:
                try: os.remove(os.path.join(avatars_dir(), base + e))
                except OSError: pass
            _write_blob(os.path.join(avatars_dir(), base + ext), avatar_bytes)
        save_account(acc)
    return acc, None


def save_privacy(username, dm=None, last_seen=None, invisible=None, dnd=None):
    with file_lock() as ok:
        if not ok: return None, "хранилище занято, повторите"
        acc = load_account(username)
        if not acc: return None, "нет аккаунта"
        p = get_privacy(acc)
        if dm in ("all", "known", "nobody"): p["dm"] = dm
        if last_seen in ("all", "nobody"): p["last_seen"] = last_seen
        if invisible is not None: p["invisible"] = bool(invisible)
        if dnd is not None: p["dnd"] = bool(dnd)
        acc["privacy"] = p
        save_account(acc)
    return acc, None


def set_block(username, target, block):
    target = canonical(target)
    if not target or not load_account(target): return None, "такого пользователя нет"
    if target == username: return None, "нельзя заблокировать себя"
    with file_lock() as ok:
        if not ok: return None, "хранилище занято, повторите"
        acc = load_account(username)
        bl = set(blocked_list(acc))
        if block: bl.add(target)
        else: bl.discard(target)
        acc["blocked"] = sorted(bl)
        save_account(acc)
    return acc, None


def list_users(query=""):
    d = os.path.join(SHARED_DIR, "accounts")
    if not os.path.isdir(d): return []
    query = (query or "").strip().lower()
    out = []
    for fn in os.listdir(d):
        if not fn.endswith(".json"): continue
        acc = cached_json(os.path.join(d, fn), None)
        if not isinstance(acc, dict): continue
        u = acc.get("username", "")
        if not u: continue
        disp = acc.get("display") or u
        if query and query not in u.lower() and query not in disp.lower(): continue
        out.append({"username": u, "display": disp, "status": acc.get("status") or "",
                    "avatar": bool(avatar_path(u))})
    out.sort(key=lambda x: x["username"].lower())
    return out


def user_info(username):
    acc = load_account(username)
    if not acc: return None
    return {"username": acc["username"], "display": acc.get("display") or acc["username"],
            "status": acc.get("status") or "", "avatar": bool(avatar_path(acc["username"])),
            "created": acc.get("created"), "dnd": get_privacy(acc)["dnd"]}


def _sid_path(sid):
    return os.path.join(SHARED_DIR, "sessions", hashlib.sha256(sid.encode()).hexdigest() + ".json")


def new_session(username):
    sid = secrets.token_urlsafe(32)
    _put_bytes(_sid_path(sid), _encrypt(json.dumps({"u": username, "ts": time.time()}).encode()))
    return sid


def get_session(sid):
    if not sid or len(sid) > 128: return None
    p = _sid_path(sid)
    try:
        with open(p, "rb") as f: j = json.loads(_decrypt(f.read()).decode("utf-8"))
    except Exception: return None
    age = time.time() - j.get("ts", 0)
    if age > SESSION_TTL:
        try: os.remove(p)
        except OSError: pass
        return None
    if age > 3600:
        try:
            j["ts"] = time.time(); _put_bytes(p, _encrypt(json.dumps(j).encode()))
        except Exception: pass
    return load_account(j.get("u", ""))


def drop_session(sid):
    try: os.remove(_sid_path(sid))
    except OSError: pass


def default_meta(room, owner=None, rtype="group"):
    return {"name": room, "type": rtype, "owner": owner, "admins": [owner] if owner else [],
            "members": None, "created": now_iso(), "dm_users": None, "hidden_for": [],
            "banned": [], "title": None, "description": "",
            "color": None, "icon": None, "avatar": None,
            "note": "", "note_by": None, "note_ts": None}


def load_meta(room):
    m = cached_json(meta_file(room), None)
    if not isinstance(m, dict): m = default_meta(room)
    for k, v in default_meta(room).items(): m.setdefault(k, v)
    return m


def save_meta(room, meta): put_json(meta_file(room), meta)
def room_exists(room): return os.path.exists(room_file(room)) or os.path.exists(meta_file(room))


def room_avatar_path(room):
    fn = load_meta(room).get("avatar")
    if not fn: return None
    p = os.path.join(avatars_dir(), os.path.basename(fn))
    return p if os.path.exists(p) else None


def set_room_avatar(room, data):
    meta = load_meta(room)
    old = meta.get("avatar")
    if old:
        try: os.remove(os.path.join(avatars_dir(), os.path.basename(old)))
        except OSError: pass
    if not data:
        meta["avatar"] = None; save_meta(room, meta); return None
    ext = sniff_image(data)
    if not ext: return "нужен PNG/JPEG/GIF/WebP/BMP"
    fn = f"room_{safe_name(room, 40)}_{uuid.uuid4().hex[:6]}{ext}"
    _write_blob(os.path.join(avatars_dir(), fn), data)
    meta["avatar"] = fn
    save_meta(room, meta)
    return None


def iter_rooms():
    d = os.path.join(SHARED_DIR, "rooms"); names = set()
    if not os.path.isdir(d): return []
    for fn in os.listdir(d):
        if fn.endswith(".meta.json"): names.add(fn[:-10])
        elif fn.endswith(".json"): names.add(fn[:-5])
    return sorted(names)


def is_member(room, user, meta=None):
    meta = meta or load_meta(room)
    if user in (meta.get("banned") or []): return False
    if meta["type"] == "dm": return user in (meta.get("dm_users") or [])
    if meta.get("members") is None: return True
    return user in meta["members"]


def is_admin(room, user, meta=None):
    meta = meta or load_meta(room)
    return meta.get("owner") == user or user in (meta.get("admins") or [])


def can_write(room, user, meta=None):
    meta = meta or load_meta(room)
    if not is_member(room, user, meta): return False
    if meta["type"] == "channel": return is_admin(room, user, meta)
    return True


def dm_room_name(a, b):
    x, y = sorted([a.lower(), b.lower()])
    return f"dm_{safe_name(x, 30)}__{safe_name(y, 30)}"


def ensure_dm(a, b):
    name = dm_room_name(a, b)
    legacy = "dm_" + "__".join(sorted([safe_name(a, 30), safe_name(b, 30)]))
    if legacy != name and os.path.exists(meta_file(legacy)): name = legacy
    meta = load_meta(name)
    if meta["type"] != "dm" or not meta.get("dm_users"):
        meta = default_meta(name, owner=a, rtype="dm")
        meta["dm_users"] = sorted([a, b]); meta["members"] = sorted([a, b])
        save_meta(name, meta)
    return name


def delete_room(room, by_user):
    meta = load_meta(room)
    if meta["type"] == "dm": return False, "ЛС нельзя удалить"
    if meta.get("owner") != by_user: return False, "удалить комнату может только владелец"
    with file_lock() as ok:
        if not ok: return False, "хранилище занято, повторите"
        if meta.get("avatar"):
            try: os.remove(os.path.join(avatars_dir(), os.path.basename(meta["avatar"])))
            except OSError: pass
        for p in (room_file(room), meta_file(room)):
            try: os.remove(p)
            except OSError: pass
            drop_cache(p)
    return True, None


def transfer_ownership(room, by_user, new_owner):
    meta = load_meta(room)
    if meta["type"] == "dm": return False, "в ЛС нет владельца"
    if meta.get("owner") != by_user: return False, "передать владение может только владелец"
    new_owner = canonical(new_owner)
    if not new_owner or not load_account(new_owner): return False, "такого пользователя нет"
    if new_owner == by_user: return False, "вы уже владелец"
    members = meta.get("members")
    if members is not None and new_owner not in members: return False, "новый владелец должен быть участником"
    admins = set(meta.get("admins") or [])
    if meta.get("owner"): admins.add(meta["owner"])
    admins.add(new_owner)
    meta["owner"] = new_owner; meta["admins"] = sorted(admins)
    save_meta(room, meta)
    return True, None


def kick_user(room, by_user, target):
    meta = load_meta(room)
    if meta["type"] == "dm": return False, "нельзя выгнать из ЛС"
    if not is_admin(room, by_user, meta): return False, "нет прав"
    target = canonical(target)
    if not target: return False, "укажите пользователя"
    if target == meta.get("owner"): return False, "нельзя выгнать владельца"
    if target == by_user: return False, "используйте «Покинуть комнату»"
    members = meta.get("members")
    if members is not None:
        if target not in members: return False, "этот пользователь не участник"
        meta["members"] = [u for u in members if u != target]
    else:
        meta["banned"] = sorted(set(meta.get("banned") or []) | {target})
    meta["admins"] = [x for x in (meta.get("admins") or []) if x != target]
    meta["hidden_for"] = sorted(set(meta.get("hidden_for") or []) | {target})
    save_meta(room, meta)
    return True, None


def leave_room(room, user):
    meta = load_meta(room)
    if meta["type"] != "dm" and meta.get("owner") == user:
        return False, "владелец не может выйти: передайте владение или удалите комнату"
    if meta["type"] != "dm" and meta.get("members") is not None:
        if user not in meta["members"]: return False, "вы не участник"
        meta["members"] = [u for u in meta["members"] if u != user]
        meta["admins"] = [u for u in (meta.get("admins") or []) if u != user]
    meta["hidden_for"] = sorted(set(meta.get("hidden_for") or []) | {user})
    save_meta(room, meta)
    return True, None


def reveal_room(room, user):
    meta = load_meta(room)
    if user in (meta.get("hidden_for") or []):
        meta["hidden_for"] = [u for u in meta["hidden_for"] if u != user]
        save_meta(room, meta)


class RoomError(Exception): pass


def read_room(room):
    p = room_file(room)
    with CACHE_LOCK:
        key = _stat_key(p)
        if key is None:
            ROOM_CACHE.pop(p, None); return [], "0"
        c = ROOM_CACHE.get(p)
        if c and c["key"] == key: return copy.deepcopy(c["msgs"]), c["ver"]
    last_err = None
    for attempt in range(6):
        try:
            with open(p, "rb") as f: raw = f.read()
        except FileNotFoundError:
            return [], "0"
        key2 = _stat_key(p)
        try:
            msgs = json.loads(_decrypt(raw).decode("utf-8")) if raw else []
        except Exception as e:
            last_err = e; time.sleep(0.03); continue
        if not isinstance(msgs, list): raise RoomError("повреждённый файл комнаты")
        if key2 == key:
            ver = f"{key[0]}:{key[1]}"
            with CACHE_LOCK: ROOM_CACHE[p] = {"key": key, "msgs": msgs, "ver": ver}
            return copy.deepcopy(msgs), ver
        key = key2
        if attempt >= 2: return msgs, f"vol:{time.time_ns()}"
        time.sleep(0.02)
    raise RoomError(f"комната не читается (проверьте --secret): {last_err}")


def write_room(room, msgs):
    p = room_file(room)
    now = time.time()
    for m in msgs:
        d = m.get("_del")
        if d and now - d.get("at", 0) > UNDELETE_SEC * 3: m.pop("_del", None)
    if len(msgs) > 800:
        arch = os.path.join(SHARED_DIR, "archive",
                            f"{os.path.basename(p)[:-5]}_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}.json")
        try:
            _put_bytes(arch, _encrypt(json.dumps(msgs, ensure_ascii=False).encode()))
        except Exception as e: log(f"archive error: {e}")
        keep = {m.get("id") for m in msgs[-300:]}
        keep |= {m.get("id") for m in msgs if m.get("pinned") and not m.get("deleted")}
        msgs = [m for m in msgs if m.get("id") in keep]
    _put_bytes(p, _encrypt(json.dumps(msgs, ensure_ascii=False).encode()))
    with CACHE_LOCK:
        key = _stat_key(p)
        if key: ROOM_CACHE[p] = {"key": key, "msgs": copy.deepcopy(msgs), "ver": f"{key[0]}:{key[1]}"}
        else: ROOM_CACHE.pop(p, None)


def update_room(room, mutator):
    with file_lock() as ok:
        if not ok: raise RoomError("хранилище занято, повторите через пару секунд")
        msgs, _ = read_room(room)
        result, changed = mutator(msgs)
        if changed: write_room(room, msgs)
        return result


def read_archive(path):
    with CACHE_LOCK:
        key = _stat_key(path)
        if key is None: return []
        c = ARCH_CACHE.get(path)
        if c and c["key"] == key: return c["msgs"]
    try:
        with open(path, "rb") as f: msgs = json.loads(_decrypt(f.read()).decode("utf-8"))
        if not isinstance(msgs, list): msgs = []
    except Exception:
        msgs = []
    with CACHE_LOCK: ARCH_CACHE[path] = {"key": key, "msgs": msgs}
    return msgs


def all_room_messages(room):
    items = {}
    try: cur, _ = read_room(room)
    except RoomError: cur = []
    for m in cur:
        if m.get("id"): items[m["id"]] = m
    d = os.path.join(SHARED_DIR, "archive")
    prefix = os.path.basename(room_file(room))[:-5] + "_"
    if os.path.isdir(d):
        for fn in sorted(os.listdir(d)):
            if fn.startswith(prefix) and fn.endswith(".json"):
                for m in read_archive(os.path.join(d, fn)):
                    if m.get("id"): items.setdefault(m["id"], m)
    return sorted(items.values(), key=lambda m: m.get("ts") or "")


def room_history(room, before, limit, viewer_acc):
    bl = set(blocked_list(viewer_acc))
    out = [m for m in all_room_messages(room)
           if m.get("author") not in bl and (not before or (m.get("ts") or "") < before)]
    return out[-limit:], len(out) > limit


def room_links(room, viewer_acc):
    bl = set(blocked_list(viewer_acc))
    seen = {}
    for m in reversed(all_room_messages(room)):
        if m.get("deleted") or m.get("author") in bl: continue
        for u in URL_RE.findall(m.get("text") or ""):
            u = u.rstrip(".,;:)]}")
            if u not in seen:
                seen[u] = {"url": u, "ts": m.get("ts"), "id": m.get("id"),
                           "author": m.get("author"),
                           "author_display": m.get("author_display") or m.get("author")}
    return list(seen.values())[:300]


def room_tags(room, viewer_acc):
    bl = set(blocked_list(viewer_acc))
    counts = {}
    for m in all_room_messages(room):
        if m.get("deleted") or m.get("author") in bl: continue
        for t in (m.get("tags") or []):
            counts[t] = counts.get(t, 0) + 1
    return [{"tag": t, "count": c} for t, c in sorted(counts.items(), key=lambda x: (-x[1], x[0]))][:100]


def room_gallery(room, viewer_acc):
    bl = set(blocked_list(viewer_acc))
    out = []
    for m in all_room_messages(room):
        if m.get("type") == "image" and m.get("file") and not m.get("deleted") and m.get("author") not in bl:
            out.append({"id": m.get("id"), "file": m["file"], "orig": m.get("orig") or "",
                        "ts": m.get("ts"), "size": m.get("size") or 0,
                        "author_display": m.get("author_display") or m.get("author")})
    out.reverse()
    return out[:600]


def search_all(acc, q, author="", rtype="", tag="", room="", dfrom="", dto="", limit=50, offset=0):
    me = acc["username"]; bl = set(blocked_list(acc))
    q = (q or "").strip().lower()
    tag = (tag or "").strip().lower().lstrip("#")
    rooms = [room] if room else iter_rooms()
    res = []
    for rn in rooms:
        if not room_exists(rn): continue
        meta = load_meta(rn)
        if not is_member(rn, me, meta): continue
        title = room_title(meta, me)
        for m in all_room_messages(rn):
            if m.get("deleted") or m.get("author") in bl: continue
            if author and m.get("author") != author: continue
            if rtype and m.get("type") != rtype: continue
            if tag and tag not in (m.get("tags") or []): continue
            ts = m.get("ts") or ""
            if dfrom and ts[:10] < dfrom: continue
            if dto and ts[:10] > dto: continue
            text = m.get("text") or ""
            hay = text + " " + (m.get("orig") or "")
            if q and q not in hay.lower():
                if not (rtype or tag or author or dfrom or dto): continue
                if q: continue
            snippet = text
            if q:
                i = text.lower().find(q)
                if i >= 0:
                    lo = max(0, i - 50); hi = min(len(text), i + len(q) + 90)
                    snippet = ("…" if lo else "") + text[lo:hi] + ("…" if hi < len(text) else "")
            res.append({"room": rn, "room_title": title, "id": m.get("id"), "ts": ts,
                        "author": m.get("author"),
                        "author_display": m.get("author_display") or m.get("author"),
                        "text": snippet[:240] or kind_label(m.get("type")),
                        "type": m.get("type"), "orig": m.get("orig"), "file": m.get("file"),
                        "tags": m.get("tags") or []})
    res.sort(key=lambda x: x["ts"] or "", reverse=True)
    return res[offset:offset + limit], len(res) > offset + limit


def detect_mentions(text, meta):
    found = set()
    for tok in MENTION_RE.findall(text or ""):
        if tok.lower() in ("all", "everyone", "here"):
            if meta.get("type") != "dm":
                mem = meta.get("members")
                found.update(mem if mem is not None else [u["username"] for u in list_users()])
            continue
        acc = load_account(tok)
        if acc: found.add(acc["username"])
    return sorted(found)[:200]


def append_message(room, author, text, mtype="text", extra=None):
    text = clean_text(text).strip()
    if mtype == "text" and not text: return None
    meta = load_meta(room)
    msg = {"id": uuid.uuid4().hex, "ts": now_iso(), "author": author,
           "author_display": display_of(author), "text": text[:MAX_MSG], "type": mtype,
           "reactions": {}, "edits": [], "reply_to": None, "pinned": False,
           "seen_by": [author], "mentions": [], "tags": []}
    if extra: msg.update(extra)
    if mtype in ("text", "image", "file", "video", "audio", "poll"):
        msg["mentions"] = detect_mentions(msg.get("text", ""), meta)
        msg["tags"] = detect_tags(msg.get("text", ""))

    def mut(msgs):
        msgs.append(msg); return msg, True

    m = update_room(room, mut)
    if meta["type"] == "dm" and meta.get("hidden_for"):
        meta["hidden_for"] = []; save_meta(room, meta)
    return m


def edit_message(room, mid, author, new_text):
    nt = clean_text(new_text).strip()[:MAX_MSG]

    def mut(msgs):
        for m in msgs:
            if m.get("id") == mid:
                if m.get("author") != author or m.get("deleted"): return False, False
                if m.get("type", "text") == "text" and not nt: return False, False
                m.setdefault("edits", []).append({"ts": now_iso(), "text": m.get("text", "")})
                m["text"] = nt; m["edited"] = now_iso()
                m["mentions"] = detect_mentions(nt, load_meta(room))
                m["tags"] = detect_tags(nt)
                return True, True
        return False, False

    return update_room(room, mut)


def delete_message(room, mid, author, can_admin=False):
    def mut(msgs):
        for m in msgs:
            if m.get("id") == mid and (m.get("author") == author or can_admin):
                if m.get("deleted"): return False, False
                m["_del"] = {"text": m.get("text", ""), "pinned": bool(m.get("pinned")),
                             "at": time.time(), "by": author}
                m["deleted"] = True; m["text"] = ""; m["pinned"] = False
                return True, True
        return False, False

    return update_room(room, mut)


def undelete_message(room, mid, user, can_admin=False):
    def mut(msgs):
        for m in msgs:
            if m.get("id") == mid and m.get("deleted"):
                d = m.get("_del")
                if not d: return False, False
                if time.time() - d.get("at", 0) > UNDELETE_SEC: return False, False
                if d.get("by") != user and m.get("author") != user and not can_admin: return False, False
                m["text"] = d.get("text", ""); m["pinned"] = d.get("pinned", False)
                m.pop("deleted", None); m.pop("_del", None)
                return True, True
        return False, False

    return update_room(room, mut)


def valid_emoji(emoji):
    emoji = (emoji or "").strip()
    if not emoji or len(emoji) > 16 or clean_text(emoji) != emoji: return None
    mm = CEMOJI_RE.match(emoji)
    if mm: return emoji if mm.group(1) in load_custom_emoji() else None
    return emoji


def react(room, mid, emoji, user):
    emoji = valid_emoji(emoji)
    if not emoji: return False

    def mut(msgs):
        for m in msgs:
            if m.get("id") == mid and not m.get("deleted"):
                r = m.setdefault("reactions", {})
                users = r.setdefault(emoji, [])
                if user in users:
                    users.remove(user)
                    if not users: r.pop(emoji, None)
                else:
                    users.append(user)
                return True, True
        return False, False

    return update_room(room, mut)


def pin_message(room, mid, pinned=True):
    def mut(msgs):
        t = next((m for m in msgs if m.get("id") == mid), None)
        if not t or t.get("deleted"): return (False, "нет такого сообщения"), False
        if pinned and not t.get("pinned"):
            cur = sum(1 for m in msgs if m.get("pinned") and not m.get("deleted"))
            if cur >= MAX_PINS: return (False, f"максимум {MAX_PINS} закреплённых — открепите одно"), False
        t["pinned"] = bool(pinned)
        return (True, None), True

    return update_room(room, mut)


def mark_seen_upto(room, mid, user):
    def mut(msgs):
        idx = None
        for i, m in enumerate(msgs):
            if m.get("id") == mid: idx = i; break
        if idx is None: return False, False
        changed = False
        for m in msgs[:idx + 1]:
            s = set(m.get("seen_by", []))
            if user not in s:
                s.add(user); m["seen_by"] = sorted(s); changed = True
        return True, changed

    return update_room(room, mut)


def vote(room, mid, opt_idx, user):
    def mut(msgs):
        for m in msgs:
            if m.get("id") == mid and m.get("type") == "poll" and not m.get("deleted"):
                if m.get("closed"): return False, False
                opts = m.get("options") or []
                if not (0 <= opt_idx < len(opts)): return False, False
                if m.get("multi"):
                    v = opts[opt_idx].setdefault("votes", [])
                    if user in v: v.remove(user)
                    else: v.append(user)
                else:
                    for o in opts:
                        if user in o.get("votes", []): o["votes"].remove(user)
                    opts[opt_idx].setdefault("votes", []).append(user)
                return True, True
        return False, False

    return update_room(room, mut)


def poll_close(room, mid, by_user, can_admin=False, closed=True):
    def mut(msgs):
        for m in msgs:
            if m.get("id") == mid and m.get("type") == "poll":
                if m.get("author") != by_user and not can_admin: return False, False
                m["closed"] = bool(closed); return True, True
        return False, False

    return update_room(room, mut)


def forward_message(src_room, mid, dst_room, by_user):
    src, _ = read_room(src_room)
    target = next((m for m in src if m.get("id") == mid), None)
    if not target or target.get("deleted"): return None
    cp = dict(target)
    cp.update({"id": uuid.uuid4().hex, "ts": now_iso(), "author": by_user,
               "author_display": display_of(by_user), "forwarded_from": src_room,
               "forwarded_author": target.get("author"),
               "forwarded_author_display": target.get("author_display") or target.get("author"),
               "reactions": {}, "seen_by": [by_user], "pinned": False, "edits": [], "reply_to": None})
    cp.pop("edited", None); cp.pop("_del", None)
    if cp.get("type") == "poll":
        cp["options"] = [{"text": o.get("text", ""), "votes": []} for o in cp.get("options", [])]
        cp["closed"] = False; cp.pop("quiz", None)

    def mut(msgs):
        msgs.append(cp); return cp, True

    return update_room(dst_room, mut)


def touch_presence(acc):
    u = acc["username"]
    if time.time() - LAST_TOUCH.get(u, 0) < 10: return
    LAST_TOUCH[u] = time.time()
    p = os.path.join(SHARED_DIR, "presence", f"{hashlib.md5(u.encode()).hexdigest()}.json")
    pr = get_privacy(acc)
    try:
        put_json(p, {"username": u, "display": acc.get("display"), "status": acc.get("status") or "",
                     "ts": time.time(), "dnd": pr["dnd"], "invisible": pr["invisible"]})
    except Exception: pass


def _presence_all():
    out = []
    d = os.path.join(SHARED_DIR, "presence")
    if not os.path.isdir(d): return out
    for fn in os.listdir(d):
        j = cached_json(os.path.join(d, fn), None)
        if isinstance(j, dict) and j.get("username"): out.append(j)
    return out


def list_presence(viewer=None):
    now = time.time()
    bl = set(blocked_list(load_account(viewer))) if viewer else set()
    out = []
    for j in _presence_all():
        if now - j.get("ts", 0) >= 30: continue
        if j.get("invisible") and j["username"] != viewer: continue
        if j["username"] in bl: continue
        out.append(j)
    return out


def last_seen_map(viewer):
    out = {}
    for j in _presence_all():
        u = j["username"]
        if u == viewer or can_see_last_seen(viewer, load_account(u)):
            out[u] = j.get("ts", 0)
    return out


def set_typing(room, acc):
    p = os.path.join(SHARED_DIR, "typing",
                     f"{hashlib.md5(acc['username'].encode()).hexdigest()}_{safe_name(room, 60)}.json")
    try:
        put_json(p, {"username": acc["username"], "display": acc.get("display"),
                     "room": room, "ts": time.time()})
    except Exception: pass


def _typing_entries(me):
    d = os.path.join(SHARED_DIR, "typing")
    if not os.path.isdir(d): return []
    now = time.time()
    bl = set(blocked_list(load_account(me)))
    out = []
    for fn in os.listdir(d):
        if not fn.endswith(".json"): continue
        j = cached_json(os.path.join(d, fn), None)
        if isinstance(j, dict) and now - j.get("ts", 0) < 5 \
                and j.get("username") != me and j.get("username") not in bl:
            out.append(j)
    return out


def list_typing(room, me):
    return [j.get("display") or j.get("username")
            for j in _typing_entries(me) if j.get("room") == room]


def typing_map(me):
    out = {}
    for j in _typing_entries(me):
        out.setdefault(j.get("room"), []).append(j.get("display") or j.get("username"))
    return out


def cleanup():
    now = time.time()
    for sub, ttl in (("typing", 120), ("presence", 7 * 86400)):
        d = os.path.join(SHARED_DIR, sub)
        for fn in os.listdir(d):
            p = os.path.join(d, fn)
            try:
                if now - os.path.getmtime(p) > ttl:
                    os.remove(p); drop_cache(p)
            except OSError: pass
    d = os.path.join(SHARED_DIR, "sessions")
    for fn in os.listdir(d):
        p = os.path.join(d, fn)
        try:
            if now - os.path.getmtime(p) > SESSION_TTL + 86400: os.remove(p)
        except OSError: pass
    pd = os.path.join(SHARED_DIR, "files", ".parts")
    if os.path.isdir(pd):
        for uid in os.listdir(pd):
            p = os.path.join(pd, uid)
            try:
                if now - os.path.getmtime(p) > 86400: shutil.rmtree(p, ignore_errors=True)
            except OSError: pass

    try:
        used_files = set()
        for room in iter_rooms():
            for m in all_room_messages(room):
                if m.get("file"): used_files.add(m["file"])
        
        files_dir = os.path.join(SHARED_DIR, "files")
        if os.path.isdir(files_dir):
            for fn in os.listdir(files_dir):
                if fn.startswith("."): continue
                p = os.path.join(files_dir, fn)
                if os.path.isfile(p) and fn not in used_files:
                    if now - os.path.getmtime(p) > 3600:
                        try: os.remove(p)
                        except OSError: pass
    except Exception as e:
        log(f"garbage collector error: {e}")


def sweeper():
    while True:
        time.sleep(300)
        try: cleanup()
        except Exception: pass


def load_stickers_meta(): return cached_json(os.path.join(stickers_dir(), "meta.json"), {}) or {}
def save_stickers_meta(m): put_json(os.path.join(stickers_dir(), "meta.json"), m)


def list_stickers():
    d = stickers_dir()
    if not os.path.isdir(d): return []
    meta = load_stickers_meta()
    return [{"name": fn, "by": (meta.get(fn) or {}).get("by"), "ts": (meta.get(fn) or {}).get("ts"),
             "pack": (meta.get(fn) or {}).get("pack", "Общие")}
            for fn in sorted(os.listdir(d)) if fn.lower().endswith(IMG_EXT)]


def load_custom_emoji(): return cached_json(os.path.join(cemoji_dir(), "meta.json"), {}) or {}
def save_custom_emoji(m): put_json(os.path.join(cemoji_dir(), "meta.json"), m)


def can_access_file(name, user):
    for room in iter_rooms():
        meta = load_meta(room)
        if not is_member(room, user, meta): continue
        try: msgs, _ = read_room(room)
        except RoomError: continue
        if any(m.get("file") == name for m in msgs): return True
    return False


def room_files(room, viewer_acc):
    bl = set(blocked_list(viewer_acc))
    out = []
    for m in all_room_messages(room):
        if m.get("file") and m.get("type") in ("image", "file", "video", "audio") \
                and not m.get("deleted") and m.get("author") not in bl:
            out.append({"id": m.get("id"), "file": m["file"], "orig": m.get("orig") or m["file"],
                        "size": m.get("size") or 0, "ts": m.get("ts"), "type": m.get("type"),
                        "author": m.get("author"),
                        "author_display": m.get("author_display") or m.get("author")})
    out.reverse()
    return out[:500]


def room_title(meta, user):
    if meta["type"] == "dm":
        others = [u for u in (meta.get("dm_users") or []) if u != user]
        return meta.get("title") or (display_of(others[0]) if others else "?")
    return meta.get("title") or meta["name"]


def rooms_summary(user):
    out = []
    pres = list_presence(user)
    online = {p["username"] for p in pres}
    seen_map = last_seen_map(user)
    bl = set(blocked_list(load_account(user)))
    tmap = typing_map(user)
    general_ok = False
    for room in iter_rooms():
        meta = load_meta(room)
        if not is_member(room, user, meta): continue
        hidden = user in (meta.get("hidden_for") or [])
        try: msgs, _ = read_room(room)
        except RoomError: msgs = []
        msgs = [m for m in msgs if m.get("author") not in bl]
        last = next((m for m in reversed(msgs) if not m.get("deleted")), None)
        last_file = None
        for m in reversed(msgs):
            if m.get("deleted"): continue
            if m.get("file") and m.get("type") in ("image", "sticker", "video", "audio", "file"):
                last_file = {"file": m["file"], "type": m["type"], "orig": m.get("orig") or ""}
                break
        unread = sum(1 for m in msgs if m.get("author") != user
                     and user not in m.get("seen_by", []) and not m.get("deleted"))
        ment = sum(1 for m in msgs if user in (m.get("mentions") or [])
                   and m.get("author") != user and user not in m.get("seen_by", []) and not m.get("deleted"))
        preview = ""
        if last:
            t = last.get("type")
            txt = (last.get("text") or "").replace("\r", " ").replace("\n", " ")
            preview = kind_label(t) or txt[:80]
            if t == "poll": preview = "[опрос] " + txt[:60]
        dm_user, is_online, ls = None, False, None
        if meta["type"] == "dm":
            others = [u for u in (meta.get("dm_users") or []) if u != user]
            dm_user = others[0] if others else None
            is_online = dm_user in online
            ls = seen_map.get(dm_user)
        if room == "general": general_ok = True
        out.append({"name": room, "type": meta["type"], "title": room_title(meta, user),
                    "last": preview, "last_ts": last.get("ts") if last else None,
                    "last_author": (last.get("author_display") or last.get("author")) if last else None,
                    "unread": unread, "mentions": ment, "hidden": hidden,
                    "dm_user": dm_user, "online": is_online, "last_seen": ls,
                    "typing": tmap.get(room, []), "last_file": last_file,
                    "color": meta.get("color"), "icon": meta.get("icon"),
                    "avatar": bool(meta.get("avatar")), "avatar_v": meta.get("avatar") or "",
                    "has_note": bool(meta.get("note")) and meta["type"] != "dm"})
    if not general_ok and is_member("general", user):
        g = load_meta("general")
        out.insert(0, {"name": "general", "type": "group", "title": room_title(g, user), "last": "",
                       "last_ts": None, "last_author": None, "unread": 0, "mentions": 0,
                       "hidden": user in (g.get("hidden_for") or []),
                       "dm_user": None, "online": False, "last_seen": None,
                       "typing": tmap.get("general", []), "last_file": None,
                       "color": g.get("color"), "icon": g.get("icon"),
                       "avatar": bool(g.get("avatar")), "avatar_v": g.get("avatar") or "",
                       "has_note": bool(g.get("note")) and g["type"] != "dm"})
    out.sort(key=lambda x: (x["last_ts"] or ""), reverse=True)
    return out


def digest(user, since_epoch):
    acc = load_account(user)
    bl = set(blocked_list(acc))
    try: since_f = float(since_epoch)
    except (TypeError, ValueError): since_f = 0
    if since_f <= 0: since_f = time.time() - 86400
    since = datetime.fromtimestamp(since_f).isoformat(timespec="seconds")
    rooms_out = []; total = 0; total_m = 0
    for room in iter_rooms():
        meta = load_meta(room)
        if not is_member(room, user, meta): continue
        if user in (meta.get("hidden_for") or []): continue
        try: msgs, _ = read_room(room)
        except RoomError: continue
        items = [m for m in msgs if (m.get("ts") or "") > since
                 and m.get("author") != user and not m.get("deleted")
                 and m.get("author") not in bl]
        if not items: continue
        ment = sum(1 for m in items if user in (m.get("mentions") or []))
        prev = [{"id": m.get("id"), "ts": m.get("ts"),
                 "author": m.get("author_display") or m.get("author"),
                 "text": (m.get("text") or "")[:140] or kind_label(m.get("type"))} for m in items[-3:]]
        rooms_out.append({"name": room, "title": room_title(meta, user), "type": meta["type"],
                          "count": len(items), "mentions": ment,
                          "last_ts": items[-1].get("ts"), "last_id": items[-1].get("id"),
                          "items": prev, "color": meta.get("color"), "icon": meta.get("icon"),
                          "avatar": bool(meta.get("avatar")), "avatar_v": meta.get("avatar") or ""})
        total += len(items); total_m += ment
    rooms_out.sort(key=lambda r: (r["mentions"], r["last_ts"] or ""), reverse=True)
    return {"rooms": rooms_out[:25], "total": total, "mentions": total_m, "since": since}


def check_update():
    now = time.time()
    if now - UPDATE_CACHE["ts"] < 120: return UPDATE_CACHE["data"]
    data = None
    j = cached_json(os.path.join(SHARED_DIR, "update", "version.json"), None)
    if isinstance(j, dict) and j.get("version"):
        try:
            a = tuple(int(x) for x in str(j["version"]).split("."))
            b = tuple(int(x) for x in APP_VERSION.split("."))
            newer = a > b
        except Exception:
            newer = False
        if newer:
            data = {"version": str(j["version"]), "notes": str(j.get("notes") or "")[:2000],
                    "has_files": os.path.exists(os.path.join(SHARED_DIR, "update", "messenger.py"))}
    UPDATE_CACHE["ts"] = now; UPDATE_CACHE["data"] = data
    return data


def apply_update():
    src = os.path.join(SHARED_DIR, "update")
    files = [f for f in ("messenger.py", "ui.html") if os.path.exists(os.path.join(src, f))]
    if not files: return False, "в папке update нет файлов"
    bak = os.path.join(SHARED_DIR, "backup", f"code_{datetime.now().strftime('%Y%m%d_%H%M%S')}")
    try:
        os.makedirs(bak, exist_ok=True)
        for f in files:
            cur = os.path.join(SCRIPT_DIR, f)
            if os.path.exists(cur): shutil.copy2(cur, os.path.join(bak, f))
            shutil.copy2(os.path.join(src, f), cur)
    except Exception as e:
        return False, f"не удалось скопировать: {e}"
    UPDATE_CACHE["ts"] = 0
    return True, None


def upload_init(user, room, name, size, caption):
    meta = load_meta(room)
    if not room_exists(room): return None, "комната не существует"
    if not can_write(room, user, meta): return None, "нельзя писать"
    if size <= 0 or size > MAX_CHUNKED_BYTES: return None, "недопустимый размер файла"
    uid = uuid.uuid4().hex
    d = parts_dir(uid)
    os.makedirs(d, exist_ok=True)
    put_json(os.path.join(d, "info.json"),
             {"name": sanitize_filename(name), "size": size, "room": room, "author": user,
              "caption": clean_text(caption or "").strip()[:MAX_MSG], "ts": time.time(),
              "chunk": CHUNK_SIZE})
    return {"upload_id": uid, "chunk": CHUNK_SIZE,
            "total": (size + CHUNK_SIZE - 1) // CHUNK_SIZE}, None


def upload_chunk(uid, index, data, user):
    d = parts_dir(uid)
    info = cached_json(os.path.join(d, "info.json"), None)
    if not info or info.get("author") != user: return None, "нет такой загрузки"
    n = (info["size"] + info["chunk"] - 1) // info["chunk"]
    if not (0 <= index < n): return None, "неверный номер куска"
    expect = min(info["chunk"], info["size"] - index * info["chunk"])
    if len(data) != expect: return None, "размер куска не совпал"
    _put_bytes(os.path.join(d, f"p{index:06d}"), data)
    got = len([f for f in os.listdir(d) if f.startswith("p")])
    return {"received": got, "total": n}, None


def upload_status(uid, user):
    d = parts_dir(uid)
    info = cached_json(os.path.join(d, "info.json"), None)
    if not info or info.get("author") != user: return None
    idx = sorted(int(f[1:]) for f in os.listdir(d) if f.startswith("p") and f[1:].isdigit())
    return {"size": info["size"], "chunk": info["chunk"], "name": info["name"],
            "room": info["room"], "received": idx,
            "total": (info["size"] + info["chunk"] - 1) // info["chunk"]}


def upload_cancel(uid, user):
    d = parts_dir(uid)
    info = cached_json(os.path.join(d, "info.json"), None)
    if not info or info.get("author") != user: return False
    shutil.rmtree(d, ignore_errors=True)
    return True


def upload_finish(uid, user):
    d = parts_dir(uid)
    info = cached_json(os.path.join(d, "info.json"), None)
    if not info or info.get("author") != user: return None, "нет такой загрузки"
    n = (info["size"] + info["chunk"] - 1) // info["chunk"]
    missing = [i for i in range(n) if not os.path.exists(os.path.join(d, f"p{i:06d}"))]
    if missing: return None, f"не хватает кусков: {len(missing)}"
    orig = info["name"]
    unique = uuid.uuid4().hex[:8] + "_" + orig
    final = os.path.join(SHARED_DIR, "files", unique)
    tmp = final + ".asm." + uuid.uuid4().hex[:6]
    total = 0
    try:
        with open(tmp, "wb") as out:
            for i in range(n):
                with open(os.path.join(d, f"p{i:06d}"), "rb") as p:
                    while True:
                        b = p.read(1024 * 1024)
                        if not b: break
                        out.write(b); total += len(b)
        if total != info["size"]:
            os.remove(tmp); return None, "итоговый размер не совпал"
        if SECRET:
            _stream_encrypt_file(tmp, tmp + ".enc")
            os.remove(tmp)
            _safe_replace(tmp + ".enc", final)
        else:
            _safe_replace(tmp, final)
    except Exception as e:
        for p in (tmp, tmp + ".enc"):
            try: os.remove(p)
            except OSError: pass
        return None, f"ошибка сборки: {e}"
    try:
        head = _blob_range(final, 0, 63)
    except Exception:
        head = b""
    kind = media_kind(head, orig)
    try:
        append_message(info["room"], user, info.get("caption", ""), mtype=kind,
                       extra={"file": unique, "size": total, "orig": orig})
    except RoomError as e:
        return None, str(e)
    shutil.rmtree(d, ignore_errors=True)
    return {"file": unique, "size": total, "type": kind}, None


def login_delay(u):
    rec = LOGIN_FAILS.get((u or "").lower())
    if rec and rec[0] >= 5:
        left = min(2 ** (rec[0] - 5), 60) - (time.time() - rec[1])
        if left > 0: return int(left) + 1
    return 0


def login_fail(u):
    k = (u or "").lower(); rec = LOGIN_FAILS.get(k) or [0, 0]
    LOGIN_FAILS[k] = [rec[0] + 1, time.time()]


def login_ok(u): LOGIN_FAILS.pop((u or "").lower(), None)


def get_link_preview(url):
    if url in LINK_PREVIEW_CACHE:
        return LINK_PREVIEW_CACHE[url]
    
    if not LINK_PREVIEW_CACHE:
        try:
            with open(previews_file(), 'r', encoding='utf-8') as f:
                LINK_PREVIEW_CACHE.update(json.load(f))
        except Exception: pass

    if url in LINK_PREVIEW_CACHE:
        return LINK_PREVIEW_CACHE[url]

    res = {"url": url, "title": url, "desc": "", "img": ""}
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'})
        with urllib.request.urlopen(req, timeout=5) as response:
            html = response.read(300000).decode('utf-8', 'ignore')
            
            title = re.search(r'<meta[^>]+property=["\']og:title["\'][^>]+content=["\']([^"\']+)', html, re.I) or re.search(r'<title>([^<]+)</title>', html, re.I)
            desc = re.search(r'<meta[^>]+property=["\']og:description["\'][^>]+content=["\']([^"\']+)', html, re.I) or re.search(r'<meta[^>]+name=["\']description["\'][^>]+content=["\']([^"\']+)', html, re.I)
            img = re.search(r'<meta[^>]+property=["\']og:image["\'][^>]+content=["\']([^"\']+)', html, re.I)
            
            if title: res["title"] = title.group(1)
            if desc: res["desc"] = desc.group(1)
            if img: res["img"] = img.group(1)
            
            LINK_PREVIEW_CACHE[url] = res
            with open(previews_file(), 'w', encoding='utf-8') as f:
                json.dump(LINK_PREVIEW_CACHE, f)
    except Exception:
        pass
    return res


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 60

    def _send(self, code, body, ctype="application/json; charset=utf-8", cookie=None, extra=None):
        if isinstance(body, str): body = body.encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            if cookie: self.send_header("Set-Cookie", cookie)
            for k, v in (extra or {}).items(): self.send_header(k, v)
            self.end_headers(); self.wfile.write(body)
        except (ConnectionError, BrokenPipeError, OSError):
            self.close_connection = True

    def _json(self, obj, code=200, cookie=None):
        self._send(code, json.dumps(obj, ensure_ascii=False), cookie=cookie)

    def _err(self, msg, code=400): self._json({"ok": False, "error": msg}, code)

    def _body(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        return self.rfile.read(n) if n else b""

    def _form(self, body): return parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)

    def _sid(self):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "sid": return v
        return None

    def _session(self): return get_session(self._sid())

    def _csrf_ok(self):
        if self.headers.get("X-Messenger") != "1": return False
        origin = self.headers.get("Origin")
        if origin and origin != f"http://{self.headers.get('Host', '')}": return False
        return True

    def _read_multipart(self, ctype, body):
        boundary = None
        for part in ctype.split(";"):
            if part.strip().startswith("boundary="):
                boundary = part.split("=", 1)[1].strip().strip('"')
        if not boundary: return {}
        sep = ("--" + boundary).encode(); out = {}
        for ch in body.split(sep):
            if b"\r\n\r\n" not in ch: continue
            head, content = ch.split(b"\r\n\r\n", 1)
            content = content.rsplit(b"\r\n", 1)[0]
            mn = re.search(rb'name="([^"]*)"', head)
            if not mn: continue
            name = mn.group(1).decode("utf-8", "replace")
            fm = re.search(rb'filename="([^"]*)"', head)
            out[name] = (fm.group(1).decode("utf-8", "replace") if fm else None, content)
        return out

    def _user_json(self, acc):
        return {"username": acc["username"], "display": acc.get("display") or acc["username"],
                "avatar": bool(avatar_path(acc["username"])), "status": acc.get("status") or "",
                "privacy": get_privacy(acc), "blocked": blocked_list(acc), "folders": get_folders(acc)}

    def _serve_blob(self, p, max_age=300):
        ext = os.path.splitext(p)[1].lower()
        try: data = _read_blob(p)
        except Exception:
            self._err("файл зашифрован другим ключом", 500); return
        self._send(200, data, IMG_MIME.get(ext, "application/octet-stream"),
                   extra={"Cache-Control": f"private, max-age={max_age}"})

    def _send_blob(self, p, ctype, inline=True, download=None, max_age=3600):
        try: total = _blob_size(p)
        except Exception:
            self._err("файл зашифрован другим ключом", 500); return
        m = re.fullmatch(r"bytes=(\d*)-(\d*)", self.headers.get("Range", "").strip())
        start, end, partial = 0, max(0, total - 1), False
        if m and (m.group(1) or m.group(2)):
            if m.group(1):
                start = int(m.group(1)); end = int(m.group(2)) if m.group(2) else total - 1
            else:
                start = max(0, total - int(m.group(2))); end = total - 1
            end = min(end, total - 1)
            if start > end or start >= total:
                self._send(416, b"", "text/plain", extra={"Content-Range": f"bytes */{total}"}); return
            partial = True
        length = end - start + 1 if total else 0
        try:
            self.send_response(206 if partial else 200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(length))
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Cache-Control", f"private, max-age={max_age}")
            self.send_header("X-Content-Type-Options", "nosniff")
            if partial: self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
            if inline: self.send_header("Content-Disposition", "inline")
            elif download:
                self.send_header("Content-Disposition",
                                 f"attachment; filename=\"file\"; filename*=UTF-8''{quote(download)}")
            self.end_headers()
            pos = start
            while pos <= end and length:
                hi = min(pos + 1024 * 1024 - 1, end)
                self.wfile.write(_blob_range(p, pos, hi))
                pos = hi + 1
        except (ConnectionError, BrokenPipeError, OSError):
            self.close_connection = True

    def do_GET(self):
        u = urlsplit(self.path); qs = parse_qs(u.query, keep_blank_values=True)
        if u.path in ("/", "/index.html"):
            try:
                with open(os.path.join(SCRIPT_DIR, "ui.html"), "rb") as f: html = f.read()
            except OSError:
                self._send(200, "<h1>ui.html не найден рядом с messenger.py</h1>", "text/html; charset=utf-8"); return
            nonce = secrets.token_urlsafe(16)
            html = html.replace(b"__NONCE__", nonce.encode())
            csp = (f"default-src 'self'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
                   "img-src 'self' data: blob: https:; media-src 'self' blob:; frame-src 'self'; "
                   "connect-src 'self' https:; object-src 'none'; base-uri 'none'; "
                   "frame-ancestors 'none'; form-action 'self'")
            self._send(200, html, "text/html; charset=utf-8",
                       extra={"Content-Security-Policy": csp, "X-Frame-Options": "DENY",
                              "Referrer-Policy": "no-referrer"})
            return
        if u.path == "/favicon.ico":
            self._send(204, b"", "image/x-icon"); return
        if u.path == "/api/version":
            self._json({"ok": True, "version": APP_VERSION, "update": check_update()}); return
        if u.path == "/api/me":
            acc = self._session()
            if not acc: self._json({"ok": False, "error": "not logged in"})
            else: self._json({"ok": True, "user": self._user_json(acc), "crypto": bool(SECRET),
                              "dir": SHARED_DIR, "now": time.time(), "version": APP_VERSION,
                              "update": check_update()})
            return
        if u.path == "/api/health":
            self._json({"ok": True, "online": len(list_presence()), "ts": now_iso(),
                        "version": APP_VERSION}); return
        
        acc = self._session()
        if not acc: self._err("auth", 401); return
        me = acc["username"]

        if u.path == "/api/link_preview":
            url = qs.get("url", [""])[0]
            if not url: self._err("no url"); return
            self._json({"ok": True, "preview": get_link_preview(url)}); return

        if u.path == "/api/messages":
            room = qs.get("room", ["general"])[0]
            if not room_exists(room): self._err("комната не существует", 404); return
            meta = load_meta(room)
            if not is_member(room, me, meta): self._err("forbidden", 403); return
            if qs.get("reveal", ["0"])[0] == "1" and me in (meta.get("hidden_for") or []):
                reveal_room(room, me); meta = load_meta(room)
            touch_presence(acc)
            try: msgs, ver = read_room(room)
            except RoomError as e: self._err(str(e), 500); return
            client_v = qs.get("v", [""])[0]
            if qs.get("wait", ["0"])[0] == "1" and client_v == ver:
                deadline = time.time() + LONGPOLL_SEC
                rf, mf = room_file(room), meta_file(room)
                td = os.path.join(SHARED_DIR, "typing"); pd = os.path.join(SHARED_DIR, "presence")
                k0 = (_stat_key(rf), _stat_key(mf), _stat_key(td), _stat_key(pd))
                while time.time() < deadline:
                    time.sleep(0.35)
                    if (_stat_key(rf), _stat_key(mf), _stat_key(td), _stat_key(pd)) != k0: break
                try:
                    msgs, ver = read_room(room); meta = load_meta(room)
                except RoomError: pass
            bl = set(blocked_list(acc))
            msgs = [m for m in msgs if m.get("author") not in bl]
            base = {"ok": True, "v": ver, "presence": list_presence(me), "last_seen": last_seen_map(me),
                    "typing": list_typing(room, me), "meta": meta,
                    "can_write": can_write(room, me, meta), "is_admin": is_admin(room, me, meta)}
            if client_v == ver: base["unchanged"] = True
            else: base["messages"] = msgs
            self._json(base); return

        if u.path == "/api/history":
            room = qs.get("room", ["general"])[0]
            if not room_exists(room): self._err("комната не существует", 404); return
            if not is_member(room, me): self._err("forbidden", 403); return
            before = qs.get("before", [""])[0]
            try: limit = max(1, min(400, int(qs.get("limit", ["150"])[0])))
            except ValueError: limit = 150
            msgs, more = room_history(room, before, limit, acc)
            self._json({"ok": True, "messages": msgs, "has_more": more}); return

        if u.path == "/api/search":
            touch_presence(acc)
            try: limit = max(1, min(100, int(qs.get("limit", ["50"])[0])))
            except ValueError: limit = 50
            try: offset = max(0, int(qs.get("offset", ["0"])[0]))
            except ValueError: offset = 0
            items, more = search_all(acc, qs.get("q", [""])[0], qs.get("author", [""])[0],
                                     qs.get("type", [""])[0], qs.get("tag", [""])[0],
                                     qs.get("room", [""])[0], qs.get("from", [""])[0],
                                     qs.get("to", [""])[0], limit, offset)
            self._json({"ok": True, "items": items, "has_more": more, "offset": offset}); return

        if u.path == "/api/digest":
            touch_presence(acc)
            self._json({"ok": True, "digest": digest(me, qs.get("since", ["0"])[0])}); return

        if u.path == "/api/rooms":
            touch_presence(acc); self._json({"ok": True, "rooms": rooms_summary(me)}); return

        if u.path == "/api/users":
            users = list_users(qs.get("q", [""])[0])
            in_room = qs.get("in_room", [""])[0]
            if in_room:
                mem = load_meta(in_room).get("members")
                if mem is not None: users = [x for x in users if x["username"] in mem]
            online = {p["username"] for p in list_presence(me)}
            ls = last_seen_map(me); bl = set(blocked_list(acc))
            for x in users:
                x["online"] = x["username"] in online
                x["last_seen"] = ls.get(x["username"])
                x["blocked"] = x["username"] in bl
            self._json({"ok": True, "users": users}); return

        if u.path == "/api/channels":
            out = []
            q = qs.get("q", [""])[0].lower()
            for room in iter_rooms():
                meta = load_meta(room)
                if meta["type"] == "channel" and not meta.get("members"):
                    if q and q not in room.lower() and q not in (meta.get("title") or "").lower(): continue
                    out.append({"name": room, "title": room_title(meta, me), "desc": meta.get("description", "")})
            self._json({"ok": True, "channels": out}); return

        if u.path == "/api/user":
            info = user_info(qs.get("name", [""])[0])
            if not info: self._err("not found", 404); return
            info["online"] = info["username"] in {p["username"] for p in list_presence(me)}
            info["last_seen"] = last_seen_map(me).get(info["username"])
            info["blocked"] = info["username"] in blocked_list(acc)
            self._json({"ok": True, "user": info}); return

        if u.path == "/api/room/files":
            room = qs.get("room", ["general"])[0]
            if not room_exists(room): self._err("комната не существует", 404); return
            if not is_member(room, me): self._err("forbidden", 403); return
            files = room_files(room, acc)
            self._json({"ok": True, "files": files, "total_size": sum(f["size"] for f in files)}); return

        if u.path == "/api/room/links":
            room = qs.get("room", ["general"])[0]
            if not room_exists(room): self._err("комната не существует", 404); return
            if not is_member(room, me): self._err("forbidden", 403); return
            self._json({"ok": True, "links": room_links(room, acc)}); return

        if u.path == "/api/room/tags":
            room = qs.get("room", ["general"])[0]
            if not room_exists(room): self._err("комната не существует", 404); return
            if not is_member(room, me): self._err("forbidden", 403); return
            self._json({"ok": True, "tags": room_tags(room, acc)}); return

        if u.path == "/api/room/gallery":
            room = qs.get("room", ["general"])[0]
            if not room_exists(room): self._err("комната не существует", 404); return
            if not is_member(room, me): self._err("forbidden", 403); return
            self._json({"ok": True, "items": room_gallery(room, acc)}); return

        if u.path == "/api/room/avatar":
            room = qs.get("room", ["general"])[0]
            if not is_member(room, me): self._err("forbidden", 403); return
            p = room_avatar_path(room)
            if not p: self._send(404, b"", "text/plain"); return
            self._serve_blob(p, 120); return

        if u.path == "/api/upload/status":
            st = upload_status(qs.get("id", [""])[0], me)
            if not st: self._err("нет такой загрузки", 404); return
            self._json({"ok": True, "status": st}); return

        if u.path == "/api/file":
            name = os.path.basename(qs.get("name", [""])[0])
            p = os.path.join(SHARED_DIR, "files", name)
            if not name or not os.path.exists(p):
                self._send(404, "not found", "text/plain"); return
            if not can_access_file(name, me): self._err("forbidden", 403); return
            ext = os.path.splitext(name)[1].lower()
            disp = name.split("_", 1)[1] if "_" in name else name
            force_dl = qs.get("dl", ["0"])[0] == "1"
            if ext in IMG_MIME: ctype, inline = IMG_MIME[ext], True
            elif ext in MEDIA_MIME: ctype, inline = MEDIA_MIME[ext], True
            elif ext == ".pdf": ctype, inline = "application/pdf", True
            elif ext in TEXT_EXT: ctype, inline = "text/plain; charset=utf-8", True
            else: ctype, inline = "application/octet-stream", False
            if force_dl: inline = False
            self._send_blob(p, ctype, inline, disp)
            return

        if u.path == "/api/avatar":
            p = avatar_path(qs.get("user", [""])[0])
            if not p: self._send(404, b"", "text/plain"); return
            self._serve_blob(p, 120); return
        if u.path == "/api/stickers":
            self._json({"ok": True, "stickers": list_stickers()}); return
        if u.path == "/api/sticker":
            name = os.path.basename(qs.get("name", [""])[0])
            p = os.path.join(stickers_dir(), name)
            if not name or not os.path.exists(p): self._send(404, b"", "text/plain"); return
            self._serve_blob(p, 3600); return
        if u.path == "/api/custom_emoji":
            self._json({"ok": True, "emoji": load_custom_emoji()}); return
        if u.path == "/api/custom_emoji_img":
            info = load_custom_emoji().get(qs.get("name", [""])[0])
            if not info: self._send(404, b"", "text/plain"); return
            p = os.path.join(cemoji_dir(), os.path.basename(info.get("file", "")))
            if not os.path.exists(p): self._send(404, b"", "text/plain"); return
            self._serve_blob(p, 300); return
        self._send(404, "not found", "text/plain")

    def do_POST(self):
        u = urlsplit(self.path); qs = parse_qs(u.query, keep_blank_values=True)
        ctype = self.headers.get("Content-Type", "")
        cl = int(self.headers.get("Content-Length", 0) or 0)
        if not self._csrf_ok():
            self.close_connection = True; self._err("forbidden", 403); return
        if cl > MAX_UPLOAD_BYTES + 1024 * 1024:
            self.close_connection = True; self._err("слишком большой запрос", 413); return
        body = self._body()

        if u.path == "/api/register":
            f = self._form(body)
            acc, err = register(f.get("username", [""])[0], f.get("password", [""])[0], f.get("display", [""])[0])
            if err: self._err(err)
            else:
                sid = new_session(acc["username"])
                self._json({"ok": True, "user": self._user_json(acc)},
                           cookie=f"sid={sid}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL}")
            return
        if u.path == "/api/login":
            f = self._form(body); uname = f.get("username", [""])[0]
            wait = login_delay(uname)
            if wait: self._err(f"слишком много попыток, подождите {wait} с", 429); return
            acc = verify(uname, f.get("password", [""])[0])
            if not acc:
                login_fail(uname); self._err("неверный логин или пароль")
            else:
                login_ok(uname); sid = new_session(acc["username"])
                self._json({"ok": True, "user": self._user_json(acc)},
                           cookie=f"sid={sid}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL}")
            return
        if u.path == "/api/logout":
            sid = self._sid()
            if sid: drop_session(sid)
            self._json({"ok": True}, cookie="sid=; Path=/; Max-Age=0"); return

        acc = self._session()
        if not acc: self._err("auth", 401); return
        me = acc["username"]; room = qs.get("room", ["general"])[0]

        if u.path == "/api/upload/chunk":
            res, err = upload_chunk(qs.get("id", [""])[0],
                                    int(qs.get("index", ["-1"])[0] or -1), body, me)
            if err: self._err(err)
            else: self._json({"ok": True, **res})
            return
        if u.path == "/api/upload/init":
            f = self._form(body)
            try: size = int(f.get("size", ["0"])[0])
            except ValueError: size = 0
            res, err = upload_init(me, f.get("room", [""])[0], f.get("name", ["file"])[0],
                                   size, f.get("caption", [""])[0])
            if err: self._err(err)
            else: self._json({"ok": True, **res})
            return
        if u.path == "/api/upload/finish":
            f = self._form(body)
            res, err = upload_finish(f.get("id", [""])[0], me)
            if err: self._err(err)
            else: self._json({"ok": True, **res})
            return
        if u.path == "/api/upload/cancel":
            f = self._form(body)
            self._json({"ok": upload_cancel(f.get("id", [""])[0], me)}); return
        if u.path == "/api/update/apply":
            ok, err = apply_update()
            self._json({"ok": ok, "error": err, "restart": ok}); return
        if u.path == "/api/folders":
            f = self._form(body)
            try: data = json.loads(f.get("folders", ["[]"])[0])
            except Exception: data = []
            res, err = save_folders(me, data)
            if err: self._err(err)
            else: self._json({"ok": True, "folders": res})
            return
        if u.path == "/api/password":
            f = self._form(body)
            ok, err = change_password(me, f.get("old", [""])[0], f.get("new", [""])[0])
            self._json({"ok": ok, "error": err}); return
        if u.path == "/api/privacy":
            f = self._form(body)
            acc2, err = save_privacy(
                me, dm=f.get("dm", [None])[0], last_seen=f.get("last_seen", [None])[0],
                invisible=(f["invisible"][0] == "1") if "invisible" in f else None,
                dnd=(f["dnd"][0] == "1") if "dnd" in f else None)
            if err: self._err(err)
            else: self._json({"ok": True, "user": self._user_json(acc2)})
            return
        if u.path == "/api/block":
            f = self._form(body)
            acc2, err = set_block(me, f.get("username", [""])[0], f.get("block", ["1"])[0] == "1")
            if err: self._err(err)
            else: self._json({"ok": True, "blocked": blocked_list(acc2)})
            return
        if u.path == "/api/profile":
            if "multipart/form-data" in ctype:
                parts = self._read_multipart(ctype, body)
                disp = parts["display"][1].decode("utf-8", "replace") if "display" in parts else None
                st = parts["status"][1].decode("utf-8", "replace") if "status" in parts else None
                av = parts.get("avatar"); av_bytes = av[1] if av and av[1] else None
                if av_bytes and len(av_bytes) > 5 * 1024 * 1024:
                    self._err("аватар больше 5 МБ"); return
                acc2, err = save_profile(me, display=disp, avatar_bytes=av_bytes, status=st)
            else:
                f = self._form(body)
                acc2, err = save_profile(me, display=f.get("display", [None])[0], status=f.get("status", [None])[0])
            if err: self._err(err)
            else: self._json({"ok": True, "user": self._user_json(acc2)})
            return
        if u.path == "/api/room/create":
            f = self._form(body)
            name = (f.get("name", [""])[0] or "").strip()
            rtype = f.get("type", ["group"])[0]
            if rtype not in ("group", "channel"): rtype = "group"
            if not ROOM_NAME_RE.fullmatch(name):
                self._err("имя: 2–60 символов, A-Z a-z 0-9 . _ - @"); return
            if name.lower().endswith(".meta") or name.lower().startswith("dm_"):
                self._err("это имя зарезервировано"); return
            if room_exists(name): self._err("комната уже существует"); return
            meta = default_meta(name, owner=me, rtype=rtype)
            t = clean_text(f.get("title", [""])[0]).strip()[:60]
            if t: meta["title"] = t
            meta["description"] = clean_text(f.get("description", [""])[0]).strip()[:200]
            c = f.get("color", [""])[0].strip()
            if COLOR_RE.fullmatch(c): meta["color"] = c
            ic = f.get("icon", [""])[0].strip().lower()
            if ICON_RE.fullmatch(ic): meta["icon"] = ic
            if f.get("private", ["0"])[0] == "1":
                members = {canonical(x) for x in f.get("members", []) if x.strip()}
                meta["members"] = sorted({x for x in members if load_account(x)} | {me})
            save_meta(name, meta)
            with file_lock() as ok:
                if ok: write_room(name, [])
            self._json({"ok": True, "room": name}); return
        if u.path == "/api/room/note":
            f = self._form(body); name = f.get("room", [""])[0]
            if not room_exists(name): self._err("комната не существует", 404); return
            meta_n = load_meta(name)
            if meta_n["type"] == "dm": self._err("заметки недоступны в ЛС", 403); return
            if not is_admin(name, me): self._err("нет прав", 403); return
            meta = load_meta(name)
            meta["note"] = clean_text(f.get("text", [""])[0])[:4000]
            meta["note_by"] = me; meta["note_ts"] = now_iso()
            save_meta(name, meta)
            self._json({"ok": True, "meta": meta}); return
        if u.path == "/api/room/avatar":
            if "multipart/form-data" in ctype:
                parts = self._read_multipart(ctype, body)
                name = parts.get("room", (None, ""))[1].decode("utf-8", "replace") if "room" in parts else ""
                fpath = parts.get("file")
                data = fpath[1] if fpath else None
                remove = parts.get("remove", (None, "0"))[1] == b"1"
            else:
                f = self._form(body)
                name = f.get("room", [""])[0]; data = None
                remove = f.get("remove", ["0"])[0] == "1"
            if not room_exists(name): self._err("комната не существует", 404); return
            if not is_admin(name, me): self._err("нет прав", 403); return
            if data and len(data) > 3 * 1024 * 1024: self._err("картинка больше 3 МБ"); return
            err = set_room_avatar(name, None if remove else data)
            if err: self._err(err)
            else: self._json({"ok": True, "meta": load_meta(name)})
            return
        if u.path == "/api/room/delete":
            f = self._form(body); name = f.get("room", [""])[0]
            if f.get("confirm", [""])[0] != name: self._err("подтверждение не совпадает"); return
            ok, err = delete_room(name, me); self._json({"ok": ok, "error": err}); return
        if u.path == "/api/room/transfer":
            f = self._form(body)
            ok, err = transfer_ownership(f.get("room", [""])[0], me, f.get("new_owner", [""])[0])
            self._json({"ok": ok, "error": err}); return
        if u.path == "/api/room/kick":
            f = self._form(body)
            ok, err = kick_user(f.get("room", [""])[0], me, f.get("username", [""])[0])
            self._json({"ok": ok, "error": err}); return
        if u.path == "/api/room/leave":
            f = self._form(body)
            ok, err = leave_room(f.get("room", [""])[0], me)
            self._json({"ok": ok, "error": err}); return
        if u.path == "/api/room/join":
            f = self._form(body); name = f.get("room", [""])[0]
            if not room_exists(name): self._err("комната не существует", 404); return
            meta = load_meta(name)
            if meta["type"] == "dm": self._err("нельзя"); return
            if me in (meta.get("banned") or []): self._err("доступ в комнату закрыт администратором", 403); return
            if meta.get("members") is not None: self._err("в приватную комнату добавляет администратор", 403); return
            reveal_room(name, me); self._json({"ok": True}); return
        if u.path == "/api/room/meta":
            f = self._form(body); name = f.get("room", [""])[0]
            if not room_exists(name): self._err("комната не существует", 404); return
            meta = load_meta(name)
            if not is_admin(name, me, meta): self._err("нет прав", 403); return
            owner = meta.get("owner") or me
            if "title" in f: meta["title"] = clean_text(f["title"][0]).strip()[:60] or None
            if "description" in f: meta["description"] = clean_text(f["description"][0]).strip()[:200]
            if "color" in f:
                c = f["color"][0].strip()
                meta["color"] = c if COLOR_RE.fullmatch(c) else None
            if "icon" in f:
                ic = f["icon"][0].strip().lower()
                meta["icon"] = ic if ICON_RE.fullmatch(ic) else None
            if "members" in f:
                nm = {canonical(x) for x in f["members"] if x.strip()}
                nm = {x for x in nm if load_account(x)}
                meta["members"] = sorted(nm | {owner}) if nm else None
                if nm: meta["banned"] = [x for x in (meta.get("banned") or []) if x not in nm]
            if "admins" in f:
                na = {canonical(x) for x in f["admins"] if x.strip()}
                meta["admins"] = sorted({x for x in na if load_account(x)} | {owner})
            save_meta(name, meta); self._json({"ok": True, "meta": meta}); return
        if u.path == "/api/dm":
            f = self._form(body); other = canonical(f.get("username", [""])[0])
            if not other or other == me: self._err("укажите другого пользователя"); return
            ok, err = dm_allowed(me, load_account(other))
            if not ok: self._err(err, 403); return
            rname = ensure_dm(me, other); reveal_room(rname, me)
            self._json({"ok": True, "room": rname}); return
        if u.path == "/api/stickers/upload":
            parts = self._read_multipart(ctype, body); f = parts.get("file")
            if not f or not f[1]: self._err("нет файла"); return
            if len(f[1]) > 2 * 1024 * 1024: self._err("стикер больше 2 МБ"); return
            ext = sniff_image(f[1])
            if not ext: self._err("нужен PNG/JPEG/GIF/WebP/BMP"); return
            sname = uuid.uuid4().hex[:12] + ext
            _write_blob(os.path.join(stickers_dir(), sname), f[1])
            pack_name = parts["pack"][1].decode("utf-8", "replace").strip() if "pack" in parts else "Общие"
            meta = load_stickers_meta(); meta[sname] = {"by": me, "ts": now_iso(), "pack": pack_name or "Общие"}
            save_stickers_meta(meta); self._json({"ok": True, "name": sname}); return
        if u.path == "/api/stickers/delete":
            f = self._form(body); name = os.path.basename(f.get("name", [""])[0])
            meta = load_stickers_meta()
            if (meta.get(name) or {}).get("by") != me: self._err("нет прав", 403); return
            try: os.remove(os.path.join(stickers_dir(), name))
            except OSError: pass
            meta.pop(name, None); save_stickers_meta(meta); self._json({"ok": True}); return
        if u.path == "/api/custom_emoji/upload":
            parts = self._read_multipart(ctype, body); f = parts.get("file")
            if not f or not f[1]: self._err("нет файла"); return
            if len(f[1]) > 512 * 1024: self._err("эмодзи больше 512 КБ"); return
            ext = sniff_image(f[1])
            if not ext: self._err("нужен PNG/JPEG/GIF/WebP/BMP"); return
            ni = parts.get("name")
            ename = (ni[1].decode("utf-8", "replace") if ni else "") or os.path.splitext(f[0] or "e")[0]
            ename = re.sub(r"[^a-z0-9_\-]", "", ename.lower().strip())[:32] or "emoji"
            existing = load_custom_emoji()
            if ename in existing: self._err("имя уже занято"); return
            fname = ename + ext
            _write_blob(os.path.join(cemoji_dir(), fname), f[1])
            existing[ename] = {"file": fname, "by": me, "ts": now_iso()}
            save_custom_emoji(existing); self._json({"ok": True, "name": ename}); return
        if u.path == "/api/custom_emoji/delete":
            f = self._form(body); name = f.get("name", [""])[0]
            existing = load_custom_emoji(); info = existing.get(name)
            if not info: self._err("нет такого эмодзи"); return
            if info.get("by") != me: self._err("нет прав", 403); return
            try: os.remove(os.path.join(cemoji_dir(), os.path.basename(info["file"])))
            except OSError: pass
            existing.pop(name, None); save_custom_emoji(existing); self._json({"ok": True}); return

        if not room_exists(room): self._err("комната не существует", 404); return
        meta = load_meta(room)
        if not is_member(room, me, meta): self._err("forbidden", 403); return
        admin_here = is_admin(room, me, meta)

        if u.path == "/api/send":
            if not can_write(room, me, meta): self._err("в этот канал пишут только админы", 403); return
            f = self._form(body); reply_to = f.get("reply_to", [""])[0] or None
            try:
                m = append_message(room, me, f.get("text", [""])[0],
                                   extra={"reply_to": reply_to} if reply_to else None)
            except RoomError as e:
                self._err(str(e), 503); return
            self._json({"ok": bool(m), "msg": m}); return
        if u.path == "/api/sticker/send":
            if not can_write(room, me, meta): self._err("нельзя писать", 403); return
            f = self._form(body); name = os.path.basename(f.get("name", [""])[0])
            if not name or not os.path.exists(os.path.join(stickers_dir(), name)):
                self._err("нет стикера"); return
            try: m = append_message(room, me, "", mtype="sticker", extra={"file": name})
            except RoomError as e:
                self._err(str(e), 503); return
            self._json({"ok": bool(m), "msg": m}); return
        if u.path == "/api/poll":
            if not can_write(room, me, meta): self._err("нельзя писать", 403); return
            f = self._form(body)
            text = clean_text(f.get("text", [""])[0]).strip()
            opts = [clean_text(o).strip()[:120] for o in f.get("option", []) if o.strip()]
            if not text: self._err("нужен вопрос"); return
            if len(opts) < 2: self._err("минимум 2 варианта"); return
            extra = {"options": [{"text": o, "votes": []} for o in opts[:10]],
                     "multi": f.get("multi", ["0"])[0] == "1", "anon": f.get("anon", ["0"])[0] == "1",
                     "closed": False}
            quiz = f.get("quiz", [""])[0]
            if quiz != "":
                try: qi = int(quiz)
                except ValueError: qi = -1
                if 0 <= qi < len(extra["options"]): extra["quiz"] = qi
            try: m = append_message(room, me, text, mtype="poll", extra=extra)
            except RoomError as e:
                self._err(str(e), 503); return
            self._json({"ok": bool(m), "msg": m}); return
        if u.path == "/api/poll/close":
            f = self._form(body)
            self._json({"ok": poll_close(room, f.get("id", [""])[0], me, admin_here,
                                         f.get("closed", ["1"])[0] == "1")}); return
        if u.path == "/api/vote":
            f = self._form(body)
            try: idx = int(f.get("opt", ["0"])[0])
            except ValueError: idx = 0
            self._json({"ok": vote(room, f.get("id", [""])[0], idx, me)}); return
        if u.path == "/api/edit":
            f = self._form(body)
            self._json({"ok": edit_message(room, f.get("id", [""])[0], me, f.get("text", [""])[0])}); return
        if u.path == "/api/delete":
            f = self._form(body)
            self._json({"ok": delete_message(room, f.get("id", [""])[0], me, admin_here)}); return
        if u.path == "/api/undelete":
            f = self._form(body)
            self._json({"ok": undelete_message(room, f.get("id", [""])[0], me, admin_here)}); return
        if u.path == "/api/react":
            f = self._form(body)
            self._json({"ok": react(room, f.get("id", [""])[0], f.get("emoji", [""])[0], me)}); return
        if u.path == "/api/pin":
            if not admin_here and meta["type"] != "dm": self._err("закреплять могут админы", 403); return
            f = self._form(body)
            ok, err = pin_message(room, f.get("id", [""])[0], f.get("pinned", ["1"])[0] == "1")
            self._json({"ok": ok, "error": err}); return
        if u.path == "/api/seen":
            f = self._form(body); mid = f.get("id", [""])[0]
            self._json({"ok": mark_seen_upto(room, mid, me) if mid else False}); return
        if u.path == "/api/forward":
            f = self._form(body); dst = f.get("to", ["general"])[0]
            if not room_exists(dst): self._err("комната не существует", 404); return
            if not can_write(dst, me): self._err("нельзя писать в целевую комнату", 403); return
            try: cp = forward_message(room, f.get("id", [""])[0], dst, me)
            except RoomError as e:
                self._err(str(e), 503); return
            self._json({"ok": bool(cp), "msg": cp}); return
        if u.path == "/api/typing":
            set_typing(room, acc); self._json({"ok": True}); return
        if u.path == "/api/upload":
            if not can_write(room, me, meta): self._err("нельзя писать", 403); return
            parts = self._read_multipart(ctype, body); f = parts.get("file")
            if not f or not f[1]: self._err("нет файла"); return
            if len(f[1]) > MAX_UPLOAD_BYTES: self._err("файл больше 25 МБ", 413); return
            caption = clean_text(parts["caption"][1].decode("utf-8", "replace")).strip()[:MAX_MSG] if "caption" in parts else ""
            orig = sanitize_filename(f[0])
            unique = uuid.uuid4().hex[:8] + "_" + orig
            _write_blob(os.path.join(SHARED_DIR, "files", unique), f[1])
            try:
                append_message(room, me, caption, mtype=media_kind(f[1], orig),
                               extra={"file": unique, "size": len(f[1]), "orig": orig})
            except RoomError as e:
                self._err(str(e), 503); return
            self._json({"ok": True, "file": unique}); return
        self._send(404, "not found", "text/plain")

    def log_message(self, *args): pass


class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def resolve_dir(cli_dir):
    return cli_dir or os.environ.get("MESSENGER_DIR") or DEFAULT_DIR


def main():
    global ARGS, SHARED_DIR, LOG_PATH, LOCK_FILE
    ap = argparse.ArgumentParser(description="LAN-мессенджер через общую папку")
    ap.add_argument("--dir", default=None)
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--secret", default=None)
    ap.add_argument("--reset-user", default=None)
    ap.add_argument("--no-browser", action="store_true")
    ARGS = ap.parse_args()
    SHARED_DIR = os.path.abspath(resolve_dir(ARGS.dir))
    try: os.makedirs(SHARED_DIR, exist_ok=True)
    except OSError as e:
        print(f"Не могу создать папку данных {SHARED_DIR}: {e}"); sys.exit(1)
    LOG_PATH = os.path.join(SHARED_DIR, "messenger.log")
    LOCK_FILE = os.path.join(SHARED_DIR, ".lock")
    ensure_dirs(); init_crypto(ARGS.secret)
    if ARGS.reset_user:
        acc = load_account(ARGS.reset_user)
        if not acc: print(f"Нет пользователя {ARGS.reset_user}"); sys.exit(1)
        pw1 = getpass.getpass(f"Новый пароль для {ARGS.reset_user}: ")
        pw2 = getpass.getpass("Повторите: ")
        if pw1 != pw2: print("Пароли не совпадают"); sys.exit(1)
        if len(pw1) < 6: print("Пароль минимум 6 символов"); sys.exit(1)
        salt, dk = _pw_hash(pw1)
        acc["salt"] = base64.b64encode(salt).decode(); acc["hash"] = base64.b64encode(dk).decode()
        save_account(acc); print("Пароль обновлён."); sys.exit(0)
    if not room_exists("general"):
        save_meta("general", default_meta("general"))
        with file_lock() as ok:
            if ok: write_room("general", [])
    try: cleanup()
    except Exception: pass
    threading.Thread(target=sweeper, daemon=True).start()
    srv = None
    for port in range(ARGS.port, ARGS.port + 20):
        try:
            srv = ThreadingHTTPServer(("127.0.0.1", port), Handler); break
        except OSError: continue
    if srv is None: print("Не нашёл свободный порт."); sys.exit(1)
    url = f"http://127.0.0.1:{srv.server_address[1]}/"
    log(f"старт v{APP_VERSION}: dir={SHARED_DIR}, port={srv.server_address[1]}, crypto={bool(SECRET)}")
    if not SECRET: print("[i] --secret не задан: история и вложения хранятся без шифрования")
    print(f"[*] {url}")
    if not ARGS.no_browser:
        try: webbrowser.open(url)
        except Exception: pass
    try: srv.serve_forever()
    except KeyboardInterrupt: pass


if __name__ == "__main__":
    main()