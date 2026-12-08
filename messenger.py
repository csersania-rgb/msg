#!/usr/bin/env python3
# messenger.py — чат через общую папку: аккаунты, комнаты, DM, стикеры, кастом-эмодзи.

import argparse
import base64
import getpass
import hashlib
import hmac
import json
import mimetypes
import os
import re
import secrets
import socket
import sys
import threading
import time
import uuid
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, urlsplit, quote

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    HAS_CRYPTO = True
except Exception:
    HAS_CRYPTO = False

DEFAULT_DIR = r"S:\И-206а\Антонов\gg\messenger"
DEFAULT_PORT = 8000
MAX_PINS = 5
MAX_MSG = 4000
MAX_UPLOAD_BYTES = 25 * 1024 * 1024
IMG_EXT = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp")
CEMOJI_RE = re.compile(r"^:([A-Za-z0-9_\-]{1,32}):$")

ARGS = None
SHARED_DIR = None
LOG_PATH = None
LOCK_FILE = None
MSG_LOCK = threading.Lock()
SECRET = None
PBKDF2_ITERS = 200_000


def now_iso():
    return datetime.now().isoformat(timespec="seconds")


def log(msg):
    line = f"[{now_iso()}] {msg}"
    print(line)
    try:
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


def safe_name(s, maxlen=80):
    return re.sub(r"[^A-Za-z0-9_.@-]", "_", s or "")[:maxlen]


def ensure_dirs():
    for sub in ("rooms", "presence", "typing", "files", "archive",
                "accounts", "sessions", "avatars", "stickers", "custom_emoji"):
        os.makedirs(os.path.join(SHARED_DIR, sub), exist_ok=True)


def room_file(room):
    return os.path.join(SHARED_DIR, "rooms", f"{safe_name(room) or 'general'}.json")


def meta_file(room):
    return os.path.join(SHARED_DIR, "rooms", f"{safe_name(room) or 'general'}.meta.json")


def stickers_dir():
    return os.path.join(SHARED_DIR, "stickers")


def cemoji_dir():
    return os.path.join(SHARED_DIR, "custom_emoji")


def avatars_dir():
    return os.path.join(SHARED_DIR, "avatars")


# ---------- lock + safe replace ----------
def _acquire(timeout=15.0, stale_after=60.0):
    start = time.time()
    while time.time() - start < timeout:
        try:
            fd = os.open(LOCK_FILE, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.close(fd); return True
        except FileExistsError:
            try:
                if time.time() - os.path.getmtime(LOCK_FILE) > stale_after:
                    try: os.remove(LOCK_FILE)
                    except Exception: pass
                    continue
            except Exception: pass
            time.sleep(0.05)
        except Exception:
            time.sleep(0.1)
    return False


def _release():
    try: os.remove(LOCK_FILE)
    except Exception: pass


def _safe_replace(tmp, target, tries=25):
    delay = 0.03; last = None
    for _ in range(tries):
        try:
            os.replace(tmp, target); return
        except Exception as e:
            last = e; time.sleep(delay); delay = min(delay * 1.4, 0.5)
    try:
        with open(tmp, "rb") as src: data = src.read()
        time.sleep(0.1)
        with open(target, "wb") as dst: dst.write(data)
        try: os.remove(tmp)
        except Exception: pass
        return
    except Exception:
        if last: raise last
        raise


# ---------- crypto ----------
def init_crypto(secret):
    global SECRET
    SECRET = hashlib.sha256(secret.encode()).digest() if secret else None


def _encrypt(data: bytes) -> bytes:
    if not SECRET or not HAS_CRYPTO: return data
    nonce = os.urandom(12)
    return b"ENC1" + nonce + AESGCM(SECRET).encrypt(nonce, data, None)


def _decrypt(data: bytes) -> bytes:
    if not SECRET or not HAS_CRYPTO: return data
    if not data.startswith(b"ENC1"): return data
    try:
        return AESGCM(SECRET).decrypt(data[4:16], data[16:], None)
    except Exception:
        return b""


# ---------- accounts ----------
def _pw_hash(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERS)
    return salt, dk


def account_path(username):
    return os.path.join(SHARED_DIR, "accounts", f"{safe_name(username.lower(), 40)}.json")


def load_account(username):
    p = account_path(username)
    if not os.path.exists(p): return None
    try:
        with open(p, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def save_account(acc):
    p = account_path(acc["username"])
    tmp = p + f".tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(acc, f, ensure_ascii=False, indent=1)
    _safe_replace(tmp, p)


def display_of(username):
    acc = load_account(username)
    return (acc or {}).get("display") or username


def status_of(username):
    acc = load_account(username)
    return (acc or {}).get("status") or ""


def avatar_path(username):
    base = safe_name(username.lower(), 40)
    for ext in IMG_EXT:
        p = os.path.join(avatars_dir(), base + ext)
        if os.path.exists(p): return p
    return None


def register(username, password, display_name=None):
    username = (username or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username):
        return None, "юзернейм: 3–32 символа, буквы/цифры/._-"
    if load_account(username):
        return None, "такой юзернейм уже есть"
    if len(password or "") < 4:
        return None, "пароль минимум 4 символа"
    salt, dk = _pw_hash(password)
    acc = {
        "username": username,
        "display": (display_name or "").strip() or username,
        "status": "",
        "salt": base64.b64encode(salt).decode(),
        "hash": base64.b64encode(dk).decode(),
        "created": now_iso(),
    }
    save_account(acc)
    return acc, None


def verify(username, password):
    acc = load_account(username)
    if not acc: return None
    salt = base64.b64decode(acc["salt"])
    expect = base64.b64decode(acc["hash"])
    _, dk = _pw_hash(password, salt)
    if hmac.compare_digest(dk, expect):
        return acc
    return None


def change_password(username, old_pw, new_pw):
    acc = load_account(username)
    if not acc: return False, "нет аккаунта"
    salt = base64.b64decode(acc["salt"])
    expect = base64.b64decode(acc["hash"])
    _, dk = _pw_hash(old_pw or "", salt)
    if not hmac.compare_digest(dk, expect):
        return False, "неверный старый пароль"
    if len(new_pw or "") < 4:
        return False, "новый пароль минимум 4 символа"
    salt2, dk2 = _pw_hash(new_pw)
    acc["salt"] = base64.b64encode(salt2).decode()
    acc["hash"] = base64.b64encode(dk2).decode()
    save_account(acc)
    return True, None


def save_profile(username, display=None, avatar_bytes=None, avatar_ext=None, status=None):
    acc = load_account(username)
    if not acc: return None, "no account"
    if display is not None:
        acc["display"] = (display or username).strip()[:60] or username
    if status is not None:
        acc["status"] = (status or "").strip()[:80]
    save_account(acc)
    if avatar_bytes:
        base = safe_name(username.lower(), 40)
        for ext in IMG_EXT:
            try: os.remove(os.path.join(avatars_dir(), base + ext))
            except Exception: pass
        ext = avatar_ext or ".png"
        if ext.lower() not in IMG_EXT:
            ext = ".png"
        with open(os.path.join(avatars_dir(), base + ext), "wb") as f:
            f.write(avatar_bytes)
    return acc, None


def list_users(query="", online_only=False):
    d = os.path.join(SHARED_DIR, "accounts")
    if not os.path.isdir(d): return []
    query = (query or "").strip().lower()
    online = {p["username"] for p in list_presence()} if online_only else None
    out = []
    for fn in os.listdir(d):
        if not fn.endswith(".json"): continue
        try:
            with open(os.path.join(d, fn), "r", encoding="utf-8") as f:
                acc = json.load(f)
        except Exception:
            continue
        u = acc.get("username", "")
        if not u: continue
        disp = acc.get("display") or u
        st = acc.get("status") or ""
        if query and query not in u.lower() and query not in disp.lower():
            continue
        if online_only and u not in online: continue
        out.append({
            "username": u,
            "display": disp,
            "status": st,
            "avatar": bool(avatar_path(u)),
        })
    out.sort(key=lambda x: x["username"].lower())
    return out


def user_info(username):
    acc = load_account(username)
    if not acc: return None
    return {
        "username": acc["username"],
        "display": acc.get("display") or acc["username"],
        "status": acc.get("status") or "",
        "avatar": bool(avatar_path(acc["username"])),
        "created": acc.get("created"),
    }


# ---------- sessions ----------
def new_session(username):
    sid = secrets.token_urlsafe(24)
    p = os.path.join(SHARED_DIR, "sessions", f"{sid}.json")
    with open(p, "w", encoding="utf-8") as f:
        json.dump({"username": username, "ts": time.time()}, f)
    return sid


def get_session(sid):
    if not sid: return None
    p = os.path.join(SHARED_DIR, "sessions", f"{sid}.json")
    if not os.path.exists(p): return None
    try:
        with open(p, "r", encoding="utf-8") as f:
            j = json.load(f)
        if time.time() - j.get("ts", 0) > 7 * 86400: return None
        return load_account(j.get("username", ""))
    except Exception:
        return None


def drop_session(sid):
    try: os.remove(os.path.join(SHARED_DIR, "sessions", f"{sid}.json"))
    except Exception: pass


# ---------- rooms ----------
def default_meta(room, owner=None, rtype="group"):
    return {
        "name": room, "type": rtype, "owner": owner,
        "admins": [owner] if owner else [], "members": None,
        "created": now_iso(), "dm_users": None, "hidden_for": [],
    }


def load_meta(room):
    p = meta_file(room)
    if not os.path.exists(p): return default_meta(room)
    try:
        with open(p, "r", encoding="utf-8") as f:
            m = json.load(f)
    except Exception:
        return default_meta(room)
    m.setdefault("name", room); m.setdefault("type", "group")
    m.setdefault("owner", None); m.setdefault("admins", [])
    m.setdefault("members", None); m.setdefault("dm_users", None)
    m.setdefault("hidden_for", [])
    return m


def save_meta(room, meta):
    p = meta_file(room)
    tmp = p + f".tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=1)
    _safe_replace(tmp, p)


def is_member(room, user, meta=None):
    meta = meta or load_meta(room)
    if meta["type"] == "dm":
        return user in (meta.get("dm_users") or [])
    if meta.get("members") is None: return True
    return user in meta["members"]


def is_admin(room, user, meta=None):
    meta = meta or load_meta(room)
    return meta.get("owner") == user or user in (meta.get("admins") or [])


def can_write(room, user, meta=None):
    meta = meta or load_meta(room)
    if not is_member(room, user, meta): return False
    if meta["type"] == "channel":
        return is_admin(room, user, meta)
    return True


def dm_room_name(a, b):
    x, y = sorted([a, b])
    return f"dm_{safe_name(x, 30)}__{safe_name(y, 30)}"


def ensure_dm(a, b):
    name = dm_room_name(a, b)
    meta = load_meta(name)
    if meta["type"] != "dm" or not meta.get("dm_users"):
        meta = default_meta(name, owner=a, rtype="dm")
        meta["dm_users"] = sorted([a, b])
        meta["members"] = sorted([a, b])
        save_meta(name, meta)
    return name


def delete_room(room, by_user):
    meta = load_meta(room)
    if meta["type"] == "dm":
        return False, "ЛС нельзя удалить"
    if meta.get("owner") != by_user:
        return False, "удалить комнату может только владелец"
    try: os.remove(room_file(room))
    except FileNotFoundError: pass
    try: os.remove(meta_file(room))
    except FileNotFoundError: pass
    return True, None


def transfer_ownership(room, by_user, new_owner):
    meta = load_meta(room)
    if meta["type"] == "dm":
        return False, "в ЛС нет владельца"
    if meta.get("owner") != by_user:
        return False, "передать владение может только владелец"
    new_owner = (new_owner or "").strip().lstrip("@")
    if not new_owner or not load_account(new_owner):
        return False, "такого пользователя нет"
    if new_owner == by_user:
        return False, "вы уже владелец"
    members = meta.get("members")
    if members is not None and new_owner not in members:
        return False, "новый владелец должен быть участником"
    old_owner = meta.get("owner")
    meta["owner"] = new_owner
    admins = set(meta.get("admins") or [])
    if old_owner: admins.add(old_owner)
    admins.add(new_owner)
    meta["admins"] = sorted(admins)
    save_meta(room, meta)
    return True, None


def kick_user(room, by_user, target):
    meta = load_meta(room)
    if meta["type"] == "dm":
        return False, "нельзя выгнать из ЛС"
    if not is_admin(room, by_user, meta):
        return False, "нет прав"
    target = (target or "").strip().lstrip("@")
    if target == meta.get("owner"):
        return False, "нельзя выгнать владельца"
    members = meta.get("members")
    if members is None:
        hidden = set(meta.get("hidden_for") or [])
        hidden.add(target); meta["hidden_for"] = sorted(hidden)
    else:
        if target not in members:
            return False, "этот пользователь не участник"
        members.remove(target); meta["members"] = members
        if target in (meta.get("admins") or []):
            meta["admins"] = [x for x in meta["admins"] if x != target]
    save_meta(room, meta)
    return True, None


def leave_room(room, user):
    meta = load_meta(room)
    if meta["type"] == "dm":
        users = meta.get("dm_users") or []
        if user not in users: return False, "вы не участник"
        hidden = set(meta.get("hidden_for") or []); hidden.add(user)
        meta["hidden_for"] = sorted(hidden); save_meta(room, meta)
        return True, None
    members = meta.get("members")
    if members is None:
        hidden = set(meta.get("hidden_for") or []); hidden.add(user)
        meta["hidden_for"] = sorted(hidden); save_meta(room, meta)
        return True, None
    if user not in members: return False, "вы не участник"
    if meta.get("owner") == user:
        return False, "владелец не может выйти: передайте владение или удалите комнату"
    members.remove(user)
    if meta.get("admins") and user in meta["admins"]:
        meta["admins"].remove(user)
    meta["members"] = members; save_meta(room, meta)
    return True, None


def reveal_room(room, user):
    meta = load_meta(room)
    if not meta.get("hidden_for"): return
    if user in meta["hidden_for"]:
        meta["hidden_for"] = [u for u in meta["hidden_for"] if u != user]
        save_meta(room, meta)


def read_room(room):
    p = room_file(room)
    with MSG_LOCK:
        if not os.path.exists(p): return []
        try:
            raw = _decrypt(open(p, "rb").read())
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, list) else []
        except Exception as e:
            log(f"read_room({room}): {e}")
            return []


def write_room(room, msgs):
    p = room_file(room)
    with MSG_LOCK:
        ok = _acquire()
        try:
            msgs = msgs[-800:]
            if len(msgs) > 600:
                arch = os.path.join(SHARED_DIR, "archive",
                    f"{os.path.basename(p)[:-5]}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
                try:
                    with open(arch, "wb") as f:
                        f.write(_encrypt(json.dumps(msgs, ensure_ascii=False, indent=1).encode()))
                except Exception as e:
                    log(f"archive error: {e}")
                msgs = msgs[-300:]
            raw = _encrypt(json.dumps(msgs, ensure_ascii=False, indent=1).encode())
            tmp = p + f".tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}"
            with open(tmp, "wb") as f: f.write(raw)
            _safe_replace(tmp, p)
        finally:
            if ok: _release()


def append_message(room, author, text, mtype="text", extra=None):
    text = (text or "").strip()
    if not text and mtype == "text": return None
    msg = {
        "id": uuid.uuid4().hex, "ts": now_iso(),
        "author": author, "author_display": display_of(author),
        "text": text[:MAX_MSG], "type": mtype,
        "reactions": {}, "edits": [], "reply_to": None,
        "pinned": False, "seen_by": [author],
    }
    if extra: msg.update(extra)
    msgs = read_room(room)
    msgs.append(msg); write_room(room, msgs)
    return msg


def edit_message(room, mid, author, new_text, can_admin=False):
    msgs = read_room(room)
    for m in msgs:
        if m.get("id") == mid and (m.get("author") == author or can_admin):
            old = m.get("text", "")
            m.setdefault("edits", []).append({"ts": now_iso(), "text": old})
            m["text"] = (new_text or "").strip()[:MAX_MSG]
            m["edited"] = now_iso()
            write_room(room, msgs); return True
    return False


def delete_message(room, mid, author, can_admin=False):
    msgs = read_room(room)
    for m in msgs:
        if m.get("id") == mid and (m.get("author") == author or can_admin):
            m["deleted"] = True; m["text"] = ""
            write_room(room, msgs); return True
    return False


def react(room, mid, emoji, user):
    emoji = (emoji or "").strip()
    if not emoji: return False
    mm = CEMOJI_RE.match(emoji)
    if mm:
        if mm.group(1) not in load_custom_emoji():
            return False
    elif len(emoji) > 8:
        return False
    msgs = read_room(room)
    for m in msgs:
        if m.get("id") == mid:
            r = m.setdefault("reactions", {})
            already = False
            for e, users in list(r.items()):
                if user in users:
                    if e == emoji: already = True
                    users.remove(user)
                    if not users: r.pop(e, None)
            if not already:
                r.setdefault(emoji, []).append(user)
            write_room(room, msgs); return True
    return False


def pin_message(room, mid, pinned=True):
    msgs = read_room(room)
    target = next((m for m in msgs if m.get("id") == mid), None)
    if not target: return False, "нет такого сообщения"
    if pinned and not target.get("pinned"):
        cur = sum(1 for m in msgs if m.get("pinned") and not m.get("deleted"))
        if cur >= MAX_PINS:
            return False, f"максимум {MAX_PINS} закреплённых — открепите одно"
    target["pinned"] = bool(pinned)
    write_room(room, msgs); return True, None


def mark_seen_upto(room, mid, user):
    msgs = read_room(room)
    idx = None
    for i, m in enumerate(msgs):
        if m.get("id") == mid: idx = i; break
    if idx is None: return False
    changed = False
    for i in range(idx + 1):
        m = msgs[i]
        s = set(m.get("seen_by", []))
        if user not in s:
            s.add(user); m["seen_by"] = sorted(s); changed = True
    if changed: write_room(room, msgs)
    return True


def mark_all_seen(room, user):
    msgs = read_room(room)
    changed = False
    for m in msgs:
        s = set(m.get("seen_by", []))
        if user not in s:
            s.add(user); m["seen_by"] = sorted(s); changed = True
    if changed: write_room(room, msgs)
    return True


def vote(room, mid, opt_idx, user):
    msgs = read_room(room)
    for m in msgs:
        if m.get("id") == mid and m.get("type") == "poll":
            opts = m.setdefault("options", [])
            if 0 <= opt_idx < len(opts):
                for o in opts:
                    if user in o.get("votes", []): o["votes"].remove(user)
                opts[opt_idx].setdefault("votes", []).append(user)
                write_room(room, msgs); return True
    return False


def forward_message(src_room, mid, dst_room, by_user):
    src = read_room(src_room)
    target = next((m for m in src if m.get("id") == mid), None)
    if not target: return None
    copy = dict(target)
    copy.update({
        "id": uuid.uuid4().hex, "ts": now_iso(),
        "author": by_user, "author_display": display_of(by_user),
        "text": target.get("text", ""),
        "forwarded_from": src_room,
        "forwarded_author": target.get("author"),
        "forwarded_author_display": target.get("author_display") or target.get("author"),
        "reactions": {}, "seen_by": [by_user], "pinned": False, "edits": [],
    })
    dst = read_room(dst_room); dst.append(copy); write_room(dst_room, dst)
    return copy


def rooms_summary(user):
    d = os.path.join(SHARED_DIR, "rooms")
    out = []
    if not os.path.isdir(d): return out
    seen = set()
    for fn in sorted(os.listdir(d)):
        if not fn.endswith(".json") or fn.endswith(".meta.json"): continue
        room = fn[:-5]
        if room in seen: continue
        seen.add(room)
        meta = load_meta(room)
        if user in (meta.get("hidden_for") or []): continue
        if not is_member(room, user, meta): continue
        msgs = read_room(room)
        last = None
        for m in reversed(msgs):
            if not m.get("deleted"): last = m; break
        unread = sum(1 for m in msgs
                     if m.get("author") != user
                     and user not in m.get("seen_by", [])
                     and not m.get("deleted"))
        preview = ""
        if last:
            t = last.get("type")
            if t == "sticker": preview = "[стикер]"
            elif t == "image": preview = "[картинка]"
            elif t == "file": preview = "[файл]"
            elif t == "poll": preview = "[опрос] " + (last.get("text") or "")[:60]
            else: preview = (last.get("text") or "")[:80]
        title = room
        if meta["type"] == "dm":
            other = [u for u in (meta.get("dm_users") or []) if u != user]
            title = "@" + (other[0] if other else "?")
        out.append({
            "name": room, "type": meta["type"], "title": title,
            "last": preview, "last_ts": last.get("ts") if last else None,
            "last_author": (last.get("author_display") or last.get("author")) if last else None,
            "unread": unread,
        })
    if not any(r["name"] == "general" for r in out):
        out.insert(0, {"name": "general", "type": "group", "title": "general",
                       "last": "", "last_ts": None, "last_author": None, "unread": 0})
    out.sort(key=lambda x: (x["last_ts"] or ""), reverse=True)
    return out


# ---------- presence / typing ----------
def touch_presence(acc):
    p = os.path.join(SHARED_DIR, "presence", f"{hashlib.md5(acc['username'].encode()).hexdigest()}.json")
    try:
        json.dump({"username": acc["username"], "display": acc.get("display"),
                   "status": acc.get("status") or "", "ts": time.time()},
                  open(p, "w", encoding="utf-8"))
    except Exception: pass


def list_presence():
    out = []
    d = os.path.join(SHARED_DIR, "presence")
    if not os.path.isdir(d): return out
    now = time.time()
    for fn in os.listdir(d):
        try:
            j = json.load(open(os.path.join(d, fn), encoding="utf-8"))
            if now - j.get("ts", 0) < 30: out.append(j)
        except Exception: continue
    return out


def set_typing(room, acc):
    p = os.path.join(SHARED_DIR, "typing",
                     f"{hashlib.md5(acc['username'].encode()).hexdigest()}_{safe_name(room, 60)}.json")
    try:
        json.dump({"username": acc["username"], "display": acc.get("display"),
                   "room": room, "ts": time.time()}, open(p, "w", encoding="utf-8"))
    except Exception: pass


def list_typing(room, me):
    out = []
    d = os.path.join(SHARED_DIR, "typing")
    if not os.path.isdir(d): return out
    now = time.time()
    for fn in os.listdir(d):
        if not fn.endswith(".json"): continue
        try:
            j = json.load(open(os.path.join(d, fn), encoding="utf-8"))
            if j.get("room") == room and now - j.get("ts", 0) < 5 and j.get("username") != me:
                out.append(j.get("display") or j.get("username"))
        except Exception: continue
    return out


# ---------- stickers / custom emoji ----------
def stickers_meta_path():
    return os.path.join(stickers_dir(), "meta.json")


def load_stickers_meta():
    p = stickers_meta_path()
    if not os.path.exists(p): return {}
    try:
        with open(p, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception: return {}


def save_stickers_meta(meta):
    p = stickers_meta_path()
    tmp = p + f".tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=1)
    _safe_replace(tmp, p)


def list_stickers():
    d = stickers_dir()
    if not os.path.isdir(d): return []
    meta = load_stickers_meta()
    out = []
    for fn in sorted(os.listdir(d)):
        if fn.lower().endswith(IMG_EXT):
            info = meta.get(fn) or {}
            out.append({"name": fn, "by": info.get("by"), "ts": info.get("ts")})
    return out


def load_custom_emoji():
    p = os.path.join(cemoji_dir(), "meta.json")
    if not os.path.exists(p): return {}
    try:
        with open(p, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception: return {}


def save_custom_emoji(meta):
    p = os.path.join(cemoji_dir(), "meta.json")
    tmp = p + f".tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=1)
    _safe_replace(tmp, p)


# ---------- HTTP ----------
class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="application/json; charset=utf-8", cookie=None):
        if isinstance(body, str): body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if cookie: self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code=200, cookie=None):
        self._send(code, json.dumps(obj, ensure_ascii=False), cookie=cookie)

    def _body(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        return self.rfile.read(n) if n else b""

    def _session(self):
        c = self.headers.get("Cookie", "")
        for part in c.split(";"):
            k, _, v = part.strip().partition("=")
            if k == "sid": return get_session(v)
        return None

    def _read_multipart(self, ctype, body):
        boundary = None
        for part in ctype.split(";"):
            if part.strip().startswith("boundary="):
                boundary = part.split("=", 1)[1].strip().strip('"')
        if not boundary: return {}
        sep = ("--" + boundary).encode()
        out = {}
        for ch in body.split(sep):
            if b"\r\n\r\n" not in ch: continue
            head, content = ch.split(b"\r\n\r\n", 1)
            content = content.rsplit(b"\r\n", 1)[0]
            mn = re.search(rb'name="([^"]*)"', head)
            if not mn: continue
            name = mn.group(1).decode("utf-8", "replace")
            fm = re.search(rb'filename="([^"]*)"', head)
            fname = fm.group(1).decode("utf-8", "replace") if fm else None
            out[name] = (fname, content)
        return out

    def _user_json(self, acc):
        return {
            "username": acc["username"],
            "display": acc.get("display") or acc["username"],
            "avatar": bool(avatar_path(acc["username"])),
            "status": acc.get("status") or "",
        }

    # ---------------- GET ----------------
    def do_GET(self):
        u = urlsplit(self.path); qs = parse_qs(u.query)

        if u.path in ("/", "/index.html"):
            html_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ui.html")
            if os.path.exists(html_path):
                self._send(200, open(html_path, "rb").read(), "text/html; charset=utf-8")
            else:
                self._send(200, "<h1>ui.html не найден</h1>", "text/html; charset=utf-8")
            return

        if u.path == "/api/me":
            acc = self._session()
            if not acc: self._json({"ok": False, "error": "not logged in"})
            else: self._json({"ok": True, "user": self._user_json(acc)})
            return

        if u.path == "/api/messages":
            acc = self._session()
            if not acc: self._json({"ok": False, "error": "auth"}, 401); return
            me = acc["username"]; room = qs.get("room", ["general"])[0]
            meta = load_meta(room)
            if not is_member(room, me, meta):
                self._json({"ok": False, "error": "forbidden"}, 403); return
            if meta["type"] == "dm" and me in (meta.get("hidden_for") or []):
                reveal_room(room, me); meta = load_meta(room)
            touch_presence(acc)
            self._json({
                "ok": True, "messages": read_room(room),
                "presence": list_presence(),
                "typing": list_typing(room, me),
                "meta": meta,
                "can_write": can_write(room, me, meta),
                "is_admin": is_admin(room, me, meta),
            })
            return

        if u.path == "/api/rooms":
            acc = self._session()
            if not acc: self._json({"ok": False, "error": "auth"}, 401); return
            touch_presence(acc)
            self._json({"ok": True, "rooms": rooms_summary(acc["username"])})
            return

        if u.path == "/api/users":
            acc = self._session()
            if not acc: self._json({"ok": False, "error": "auth"}, 401); return
            query = qs.get("q", [""])[0]
            in_room = qs.get("in_room", [""])[0]
            users = list_users(query)
            if in_room:
                meta = load_meta(in_room)
                mem = meta.get("members")
                if mem is not None:
                    users = [u for u in users if u["username"] in mem]
            online = {p["username"] for p in list_presence()}
            for u2 in users:
                u2["online"] = u2["username"] in online
            self._json({"ok": True, "users": users})
            return

        if u.path == "/api/user":
            acc = self._session()
            if not acc: self._json({"ok": False, "error": "auth"}, 401); return
            name = qs.get("name", [""])[0]
            info = user_info(name)
            if not info:
                self._json({"ok": False, "error": "not found"}, 404); return
            online = {p["username"] for p in list_presence()}
            info["online"] = info["username"] in online
            self._json({"ok": True, "user": info})
            return

        if u.path == "/api/health":
            self._json({"ok": True, "user": (self._session() or {}).get("username"),
                        "online": len(list_presence()), "ts": now_iso()})
            return

        if u.path == "/api/file":
            name = os.path.basename(qs.get("name", [""])[0])
            p = os.path.join(SHARED_DIR, "files", name)
            if os.path.exists(p):
                data = open(p, "rb").read()
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Disposition", f'attachment; filename="{quote(name)}"')
                self.send_header("Content-Length", str(len(data)))
                self.end_headers(); self.wfile.write(data)
            else: self._send(404, "not found", "text/plain")
            return

        if u.path == "/api/avatar":
            name = qs.get("user", [""])[0]
            p = avatar_path(name)
            if not p: self._send(404, b"", "image/png"); return
            ctype = mimetypes.guess_type(p)[0] or "image/png"
            self._send(200, open(p, "rb").read(), ctype)
            return

        if u.path == "/api/stickers":
            self._json({"ok": True, "stickers": list_stickers()})
            return

        if u.path == "/api/sticker":
            name = os.path.basename(qs.get("name", [""])[0])
            p = os.path.join(stickers_dir(), name)
            if not os.path.exists(p): self._send(404, b"", "text/plain"); return
            ctype = mimetypes.guess_type(p)[0] or "application/octet-stream"
            self._send(200, open(p, "rb").read(), ctype)
            return

        if u.path == "/api/custom_emoji":
            self._json({"ok": True, "emoji": load_custom_emoji()})
            return

        if u.path == "/api/custom_emoji_img":
            name = qs.get("name", [""])[0]
            info = load_custom_emoji().get(name)
            if not info: self._send(404, b"", "text/plain"); return
            p = os.path.join(cemoji_dir(), info["file"])
            if not os.path.exists(p): self._send(404, b"", "text/plain"); return
            ctype = mimetypes.guess_type(p)[0] or "image/png"
            self._send(200, open(p, "rb").read(), ctype)
            return

        self._send(404, "not found", "text/plain")

    # ---------------- POST ----------------
    def do_POST(self):
        u = urlsplit(self.path); qs = parse_qs(u.query)
        ctype = self.headers.get("Content-Type", "")
        cl = int(self.headers.get("Content-Length", 0) or 0)
        if cl > MAX_UPLOAD_BYTES + 1024 * 1024:
            self._json({"ok": False, "error": "слишком большой запрос"}, 413); return
        body = self._body()

        if u.path == "/api/register":
            form = parse_qs(body.decode("utf-8", "replace"))
            acc, err = register(form.get("username", [""])[0],
                                form.get("password", [""])[0],
                                form.get("display", [None])[0])
            if err: self._json({"ok": False, "error": err})
            else:
                sid = new_session(acc["username"])
                self._json({"ok": True, "user": self._user_json(acc)},
                           cookie=f"sid={sid}; Path=/; HttpOnly")
            return
        if u.path == "/api/login":
            form = parse_qs(body.decode("utf-8", "replace"))
            acc = verify(form.get("username", [""])[0], form.get("password", [""])[0])
            if not acc: self._json({"ok": False, "error": "неверный логин или пароль"})
            else:
                sid = new_session(acc["username"])
                self._json({"ok": True, "user": self._user_json(acc)},
                           cookie=f"sid={sid}; Path=/; HttpOnly")
            return
        if u.path == "/api/logout":
            c = self.headers.get("Cookie", "")
            for part in c.split(";"):
                k, _, v = part.strip().partition("=")
                if k == "sid": drop_session(v)
            self._json({"ok": True}, cookie="sid=; Path=/; Max-Age=0")
            return

        acc = self._session()
        if not acc: self._json({"ok": False, "error": "auth"}, 401); return
        me = acc["username"]
        room = qs.get("room", ["general"])[0]

        if u.path == "/api/password":
            form = parse_qs(body.decode("utf-8", "replace"))
            ok, err = change_password(me, form.get("old", [""])[0], form.get("new", [""])[0])
            self._json({"ok": ok, "error": err}); return

        if u.path == "/api/profile":
            if "multipart/form-data" in ctype:
                parts = self._read_multipart(ctype, body)
                disp = None; st = None
                if "display" in parts:
                    disp = parts["display"][1].decode("utf-8", "replace").strip()
                if "status" in parts:
                    st = parts["status"][1].decode("utf-8", "replace").strip()
                av = parts.get("avatar")
                av_bytes = av[1] if av and av[1] else None
                av_ext = os.path.splitext(av[0].lower())[1] if av and av[0] else None
                if av_bytes and len(av_bytes) > 5 * 1024 * 1024:
                    self._json({"ok": False, "error": "аватар > 5 МБ"}); return
                acc2, err = save_profile(me, display=disp, avatar_bytes=av_bytes,
                                          avatar_ext=av_ext, status=st)
            else:
                form = parse_qs(body.decode("utf-8", "replace"))
                acc2, err = save_profile(me, display=form.get("display", [None])[0],
                                          status=form.get("status", [None])[0])
            if err: self._json({"ok": False, "error": err})
            else: self._json({"ok": True, "user": self._user_json(acc2)})
            return

        if u.path == "/api/room/create":
            form = parse_qs(body.decode("utf-8", "replace"))
            name = (form.get("name", [""])[0] or "").strip()
            rtype = form.get("type", ["group"])[0]
            is_private = form.get("private", ["0"])[0] == "1"
            members = form.get("members", [])
            if rtype not in ("group", "channel"): rtype = "group"
            if not re.fullmatch(r"[A-Za-z0-9_.@-]{2,60}", name):
                self._json({"ok": False, "error": "имя: 2–60 симв., A-Z a-z 0-9 . _ - @"}); return
            if os.path.exists(room_file(name)):
                self._json({"ok": False, "error": "комната уже существует"}); return
            meta = default_meta(name, owner=me, rtype=rtype)
            if is_private or (members and members != [""]):
                meta["members"] = sorted(set(m.strip().lstrip("@") for m in members if m.strip()) | {me})
            save_meta(name, meta); write_room(name, [])
            self._json({"ok": True, "room": name})
            return

        if u.path == "/api/room/delete":
            form = parse_qs(body.decode("utf-8", "replace"))
            name = form.get("room", [""])[0]
            confirm = form.get("confirm", [""])[0]
            if confirm != name:
                self._json({"ok": False, "error": "подтверждение не совпадает"}); return
            ok, err = delete_room(name, me)
            self._json({"ok": ok, "error": err}); return

        if u.path == "/api/room/transfer":
            form = parse_qs(body.decode("utf-8", "replace"))
            ok, err = transfer_ownership(form.get("room", [""])[0], me,
                                          form.get("new_owner", [""])[0])
            self._json({"ok": ok, "error": err}); return

        if u.path == "/api/room/kick":
            form = parse_qs(body.decode("utf-8", "replace"))
            ok, err = kick_user(form.get("room", [""])[0], me, form.get("username", [""])[0])
            self._json({"ok": ok, "error": err}); return

        if u.path == "/api/room/leave":
            form = parse_qs(body.decode("utf-8", "replace"))
            ok, err = leave_room(form.get("room", [""])[0], me)
            self._json({"ok": ok, "error": err}); return

        if u.path == "/api/dm":
            form = parse_qs(body.decode("utf-8", "replace"))
            other = (form.get("username", [""])[0] or "").strip()
            if not other or other == me:
                self._json({"ok": False, "error": "укажи другого пользователя"}); return
            if not load_account(other):
                self._json({"ok": False, "error": "такого юзернейма нет"}); return
            rname = ensure_dm(me, other); reveal_room(rname, me)
            self._json({"ok": True, "room": rname}); return

        if u.path == "/api/room/join":
            form = parse_qs(body.decode("utf-8", "replace"))
            name = form.get("room", [""])[0]
            meta = load_meta(name)
            if meta["type"] == "dm":
                self._json({"ok": False, "error": "нельзя"}); return
            if meta.get("members") is not None:
                meta["members"] = sorted(set(meta["members"]) | {me})
                save_meta(name, meta)
            self._json({"ok": True}); return

        if u.path == "/api/room/meta":
            form = parse_qs(body.decode("utf-8", "replace"))
            name = form.get("room", [""])[0]
            meta = load_meta(name)
            if meta.get("owner") != me and not is_admin(name, me, meta):
                self._json({"ok": False, "error": "нет прав"}); return
            if "members" in form:
                new_members = [x.strip().lstrip("@") for x in form["members"] if x.strip()]
                meta["members"] = None if not new_members else sorted(set(new_members) | {meta.get("owner") or me})
            if "admins" in form:
                new_admins = [x.strip().lstrip("@") for x in form["admins"] if x.strip()]
                meta["admins"] = sorted(set(new_admins) | {meta.get("owner") or me})
            save_meta(name, meta)
            self._json({"ok": True, "meta": meta}); return

        if u.path == "/api/stickers/upload":
            parts = self._read_multipart(ctype, body)
            f = parts.get("file")
            if not f or not f[1]:
                self._json({"ok": False, "error": "нет файла"}); return
            if len(f[1]) > 2 * 1024 * 1024:
                self._json({"ok": False, "error": "стикер > 2 МБ"}); return
            ext = os.path.splitext((f[0] or "s.png").lower())[1]
            if ext not in IMG_EXT:
                self._json({"ok": False, "error": "только изображения"}); return
            sid = uuid.uuid4().hex[:12] + ext
            with open(os.path.join(stickers_dir(), sid), "wb") as fp:
                fp.write(f[1])
            meta = load_stickers_meta()
            meta[sid] = {"by": me, "ts": now_iso()}
            save_stickers_meta(meta)
            self._json({"ok": True, "name": sid}); return

        if u.path == "/api/stickers/delete":
            form = parse_qs(body.decode("utf-8", "replace"))
            name = os.path.basename(form.get("name", [""])[0])
            meta = load_stickers_meta()
            info = meta.get(name) or {}
            if info.get("by") != me and not is_admin("general", me):
                self._json({"ok": False, "error": "нет прав"}); return
            try: os.remove(os.path.join(stickers_dir(), name))
            except FileNotFoundError: pass
            meta.pop(name, None); save_stickers_meta(meta)
            self._json({"ok": True}); return

        if u.path == "/api/sticker/send":
            form = parse_qs(body.decode("utf-8", "replace"))
            name = os.path.basename(form.get("name", [""])[0])
            if not name or not os.path.exists(os.path.join(stickers_dir(), name)):
                self._json({"ok": False, "error": "нет стикера"}); return
            meta = load_meta(room)
            if not can_write(room, me, meta):
                self._json({"ok": False, "error": "нельзя писать"}, 403); return
            m = append_message(room, me, "", mtype="sticker", extra={"file": name})
            self._json({"ok": bool(m), "msg": m}); return

        if u.path == "/api/custom_emoji/upload":
            parts = self._read_multipart(ctype, body)
            f = parts.get("file")
            name_in = parts.get("name")
            if not f or not f[1]:
                self._json({"ok": False, "error": "нет файла"}); return
            if len(f[1]) > 512 * 1024:
                self._json({"ok": False, "error": "эмодзи > 512 КБ"}); return
            ext = os.path.splitext((f[0] or "e.png").lower())[1]
            if ext not in IMG_EXT:
                self._json({"ok": False, "error": "только изображения"}); return
            emoji_name = (name_in[1].decode("utf-8", "replace").strip().lower() if name_in else "")
            emoji_name = re.sub(r"[^a-z0-9_\-]", "", emoji_name)[:32]
            if not emoji_name:
                emoji_name = os.path.splitext(f[0] or "e")[0].lower()
                emoji_name = re.sub(r"[^a-z0-9_\-]", "", emoji_name)[:32] or "emoji"
            existing = load_custom_emoji()
            if emoji_name in existing:
                self._json({"ok": False, "error": "имя уже занято"}); return
            fname = emoji_name + ext
            with open(os.path.join(cemoji_dir(), fname), "wb") as fp:
                fp.write(f[1])
            existing[emoji_name] = {"file": fname, "by": me, "ts": now_iso()}
            save_custom_emoji(existing)
            self._json({"ok": True, "name": emoji_name}); return

        if u.path == "/api/custom_emoji/delete":
            form = parse_qs(body.decode("utf-8", "replace"))
            name = form.get("name", [""])[0]
            existing = load_custom_emoji()
            info = existing.get(name)
            if not info:
                self._json({"ok": False, "error": "нет такого эмодзи"}); return
            if info.get("by") != me and not is_admin("general", me):
                self._json({"ok": False, "error": "нет прав"}); return
            try: os.remove(os.path.join(cemoji_dir(), info["file"]))
            except FileNotFoundError: pass
            existing.pop(name, None); save_custom_emoji(existing)
            self._json({"ok": True}); return

        meta = load_meta(room)
        if not is_member(room, me, meta):
            self._json({"ok": False, "error": "forbidden"}, 403); return
        admin_here = is_admin(room, me, meta)

        if u.path == "/api/send":
            if not can_write(room, me, meta):
                self._json({"ok": False, "error": "в этот канал пишут только админы"}, 403); return
            form = parse_qs(body.decode("utf-8", "replace"))
            text = form.get("text", [""])[0]
            reply_to = form.get("reply_to", [None])[0]
            m = append_message(room, me, text, extra={"reply_to": reply_to} if reply_to else None)
            self._json({"ok": bool(m), "msg": m}); return

        if u.path == "/api/poll":
            if not can_write(room, me, meta):
                self._json({"ok": False, "error": "нельзя"}, 403); return
            form = parse_qs(body.decode("utf-8", "replace"))
            text = form.get("text", [""])[0]
            opts = [o for o in form.get("option", []) if o.strip()]
            if len(opts) < 2:
                self._json({"ok": False, "error": "минимум 2 варианта"}); return
            m = append_message(room, me, text, mtype="poll",
                               extra={"options": [{"text": o, "votes": []} for o in opts]})
            self._json({"ok": bool(m), "msg": m}); return

        if u.path == "/api/vote":
            form = parse_qs(body.decode("utf-8", "replace"))
            try: idx = int(form.get("opt", ["0"])[0])
            except Exception: idx = 0
            self._json({"ok": vote(room, form.get("id", [""])[0], idx, me)}); return

        if u.path == "/api/edit":
            form = parse_qs(body.decode("utf-8", "replace"))
            ok = edit_message(room, form.get("id", [""])[0], me,
                              form.get("text", [""])[0], can_admin=admin_here)
            self._json({"ok": ok}); return

        if u.path == "/api/delete":
            form = parse_qs(body.decode("utf-8", "replace"))
            ok = delete_message(room, form.get("id", [""])[0], me, can_admin=admin_here)
            self._json({"ok": ok}); return

        if u.path == "/api/react":
            form = parse_qs(body.decode("utf-8", "replace"))
            self._json({"ok": react(room, form.get("id", [""])[0],
                                    form.get("emoji", [""])[0], me)}); return

        if u.path == "/api/pin":
            if not admin_here and not can_write(room, me, meta):
                self._json({"ok": False, "error": "нет прав"}, 403); return
            form = parse_qs(body.decode("utf-8", "replace"))
            ok, err = pin_message(room, form.get("id", [""])[0],
                                  form.get("pinned", ["1"])[0] == "1")
            self._json({"ok": ok, "error": err}); return

        if u.path == "/api/seen":
            form = parse_qs(body.decode("utf-8", "replace"))
            mid = form.get("id", [""])[0]
            if mid: self._json({"ok": mark_seen_upto(room, mid, me)})
            else: self._json({"ok": mark_all_seen(room, me)})
            return

        if u.path == "/api/forward":
            form = parse_qs(body.decode("utf-8", "replace"))
            dst = form.get("to", ["general"])[0]
            if not can_write(dst, me):
                self._json({"ok": False, "error": "нельзя писать в целевую комнату"}, 403); return
            cp = forward_message(room, form.get("id", [""])[0], dst, me)
            self._json({"ok": bool(cp), "msg": cp}); return

        if u.path == "/api/typing":
            set_typing(room, acc); self._json({"ok": True}); return

        if u.path == "/api/upload":
            if not can_write(room, me, meta):
                self._json({"ok": False, "error": "нельзя"}, 403); return
            parts = self._read_multipart(ctype, body)
            f = parts.get("file")
            if not f or not f[1]:
                self._json({"ok": False, "error": "no file"}); return
            if len(f[1]) > MAX_UPLOAD_BYTES:
                self._json({"ok": False, "error": "файл больше 25 МБ"}, 413); return
            caption = ""
            if "caption" in parts:
                caption = parts["caption"][1].decode("utf-8", "replace").strip()[:MAX_MSG]
            fname = f[0] or "file"
            safe = os.path.basename(fname).replace("\\", "_").replace("/", "_")
            unique = uuid.uuid4().hex[:8] + "_" + safe
            with open(os.path.join(SHARED_DIR, "files", unique), "wb") as fp:
                fp.write(f[1])
            kind = "image" if safe.lower().endswith(IMG_EXT) else "file"
            append_message(room, me, caption, mtype=kind,
                           extra={"file": unique, "size": len(f[1]), "orig": safe})
            self._json({"ok": True, "file": unique}); return

        self._send(404, "not found", "text/plain")

    def log_message(self, *args):
        pass


class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True


def main():
    global ARGS, SHARED_DIR, LOG_PATH, LOCK_FILE
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=DEFAULT_DIR)
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--secret", default=None)
    ap.add_argument("--reset-user", default=None)
    ARGS = ap.parse_args()
    SHARED_DIR = ARGS.dir
    os.makedirs(SHARED_DIR, exist_ok=True)
    LOG_PATH = os.path.join(SHARED_DIR, "messenger.log")
    LOCK_FILE = os.path.join(SHARED_DIR, ".lock")
    ensure_dirs(); init_crypto(ARGS.secret)

    if ARGS.reset_user:
        acc = load_account(ARGS.reset_user)
        if not acc:
            print(f"Нет пользователя {ARGS.reset_user}"); sys.exit(1)
        pw1 = getpass.getpass(f"Новый пароль для {ARGS.reset_user}: ")
        pw2 = getpass.getpass("Повторите: ")
        if pw1 != pw2: print("Пароли не совпадают"); sys.exit(1)
        if len(pw1) < 4: print("Пароль минимум 4 символа"); sys.exit(1)
        salt, dk = _pw_hash(pw1)
        acc["salt"] = base64.b64encode(salt).decode()
        acc["hash"] = base64.b64encode(dk).decode()
        save_account(acc); print("Пароль обновлён."); sys.exit(0)

    log(f"старт: dir={SHARED_DIR}, port={ARGS.port}, crypto={bool(SECRET)}")
    srv = ThreadingHTTPServer(("127.0.0.1", ARGS.port), Handler)
    print(f"[*] http://127.0.0.1:{ARGS.port}/")
    try: srv.serve_forever()
    except KeyboardInterrupt: pass


if __name__ == "__main__":
    main()