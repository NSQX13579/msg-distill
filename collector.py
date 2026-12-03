"""Read-only local WeChat 4.2.x DB collector forwarding to wx_firewall."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sqlite3
import struct
import tempfile
import time
import xml.etree.ElementTree as ET
from contextlib import closing
from datetime import datetime
from pathlib import Path
from typing import Any

import requests
import zstandard as zstd
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

BASE_DIR = Path(__file__).resolve().parent


def load_dotenv(env_path: Path) -> None:
    """Load simple KEY=VALUE pairs from a .env file without overriding existing env vars."""
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if not key:
            continue
        if len(val) >= 2 and val[0] == val[-1] and val[0] in {"'", '"'}:
            val = val[1:-1]
        os.environ.setdefault(key, val)


load_dotenv(BASE_DIR / ".env")

PAGE_SZ = 4096
RESERVE_SZ = 80  # IV(16) + HMAC(64)
SQLITE_HDR = b"SQLite format 3\x00"
ZSTD_DCTX = zstd.ZstdDecompressor()

DEFAULT_KEYS_FILE = Path(os.getenv("WX_KEYS_FILE", str(BASE_DIR / "all_keys.json")))
DEFAULT_STATE_FILE = Path(os.getenv("WX_STATE_FILE", str(BASE_DIR / "collector_state.json")))


def get_server_url() -> str:
    url = (os.getenv("WX_FW_URL") or "").strip().rstrip("/")
    if not url:
        port = (os.getenv("WX_FW_PORT") or "").strip()
        if port:
            url = f"http://127.0.0.1:{port}"
    if not url:
        raise RuntimeError("未配置 WX_FW_URL 或 WX_FW_PORT，请在 .env 中填写")
    return url


def get_ingest_token() -> str:
    return (os.getenv("WX_FW_TOKEN") or os.getenv("INGEST_TOKEN") or "").strip()


def auto_find_db_dir(keys_path: Path, explicit_db_dir: str = "") -> Path:
    env_dir = (explicit_db_dir or os.getenv("WX_DB_DIR") or "").strip()
    if env_dir:
        return Path(env_dir)

    if keys_path.is_file():
        try:
            raw = json.loads(keys_path.read_text(encoding="utf-8"))
            db_dir_val = str(raw.get("_db_dir") or "").strip()
            if db_dir_val and Path(db_dir_val).exists():
                return Path(db_dir_val)
        except Exception:
            pass

    for base in [Path.home() / "Documents" / "xwechat_files", Path.home() / "xwechat_files"]:
        if base.exists():
            cands = sorted(base.glob("*/db_storage"), key=lambda p: p.stat().st_mtime, reverse=True)
            if cands:
                return cands[0]
    raise RuntimeError("未自动找到 db_storage，请用 --db-dir 或 WX_DB_DIR 手动指定路径")


def load_key_map(keys_path: Path) -> dict[str, bytes]:
    if not keys_path.is_file():
        raise FileNotFoundError(f"未找到密钥文件: {keys_path}")
    raw = json.loads(keys_path.read_text(encoding="utf-8"))
    out: dict[str, bytes] = {}
    for k, v in raw.items():
        if k.startswith("_") or not isinstance(v, dict) or "enc_key" not in v:
            continue
        norm = k.replace("\\", "/").lower()
        out[norm] = bytes.fromhex(v["enc_key"])
    return out


def decrypt_page(pgno: int, raw_page: bytes, enc_key: bytes) -> bytes:
    iv = raw_page[PAGE_SZ - RESERVE_SZ : PAGE_SZ - RESERVE_SZ + 16]
    cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv))
    dec = cipher.decryptor()
    if pgno == 1:
        body = dec.update(raw_page[16 : PAGE_SZ - RESERVE_SZ]) + dec.finalize()
        page = bytearray(SQLITE_HDR + body + b"\x00" * RESERVE_SZ)
        # 切换为普通回滚日志模式，便于独立明文库直接打开
        page[18] = 1
        page[19] = 1
        return bytes(page)
    body = dec.update(raw_page[0 : PAGE_SZ - RESERVE_SZ]) + dec.finalize()
    return body + b"\x00" * RESERVE_SZ


def decrypt_db_with_wal(src_db: Path, enc_key: bytes, dst_db: Path) -> None:
    db_bytes = src_db.read_bytes()
    total_pages = len(db_bytes) // PAGE_SZ
    pages: dict[int, bytes] = {}
    for i in range(total_pages):
        pgno = i + 1
        raw = db_bytes[i * PAGE_SZ : (i + 1) * PAGE_SZ]
        pages[pgno] = decrypt_page(pgno, raw, enc_key)

    # 合并未 checkpoint 的 WAL 有效帧（带 frame-salt 过滤，防 malformed）
    wal_path = Path(str(src_db) + "-wal")
    if wal_path.exists() and wal_path.stat().st_size > 32:
        wal = wal_path.read_bytes()
        magic = struct.unpack(">I", wal[0:4])[0]
        if magic in (0x377F0682, 0x377F0683):
            wal_salt = wal[16:24]
            offset = 32
            stride = 24 + PAGE_SZ
            while offset + stride <= len(wal):
                fh = wal[offset : offset + 24]
                pgno = struct.unpack(">I", fh[0:4])[0]
                if fh[8:16] != wal_salt or pgno == 0:
                    break
                raw = wal[offset + 24 : offset + stride]
                pages[pgno] = decrypt_page(pgno, raw, enc_key)
                offset += stride

    max_pg = max(pages.keys(), default=0)
    with dst_db.open("wb") as f:
        for pgno in range(1, max_pg + 1):
            f.write(pages.get(pgno, b"\x00" * PAGE_SZ))


def wait_backfill_stable(db_dir: Path, quiet_sec: int = 15) -> None:
    msg_dir = db_dir / "message"
    if not msg_dir.exists():
        return
    last_sig = None
    stable_since = time.time()
    while True:
        files = list(msg_dir.glob("message_*.db*"))
        sig = tuple((f.name, int(f.stat().st_mtime), f.stat().st_size) for f in sorted(files))
        if sig != last_sig:
            last_sig = sig
            stable_since = time.time()
        elif time.time() - stable_since >= quiet_sec:
            return
        time.sleep(3)


def maybe_decompress(val: Any, ct: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, str):
        return val
    data = bytes(val)
    if ct == 4:
        try:
            data = ZSTD_DCTX.decompress(data)
        except Exception:
            pass
    return data.decode("utf-8", errors="replace")


def _read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
    raise ValueError("Truncated varint")


def parse_chatroom_ext_buffer(buf: Any) -> dict[str, str]:
    """Extract {wxid: group_display_name} from WeChat 4.x chat_room.ext_buffer protobuf."""
    if not isinstance(buf, (bytes, bytearray, memoryview)) or not buf:
        return {}
    raw = bytes(buf)
    members: dict[str, str] = {}
    pos = 0
    try:
        while pos < len(raw):
            tag, pos = _read_varint(raw, pos)
            fn, wt = tag >> 3, tag & 7
            if wt == 2:
                ln, pos = _read_varint(raw, pos)
                chunk = raw[pos : pos + ln]
                pos += ln
                if fn == 1:
                    p2 = 0
                    wxid = ""
                    disp = ""
                    while p2 < len(chunk):
                        t2, p2 = _read_varint(chunk, p2)
                        f2, w2 = t2 >> 3, t2 & 7
                        if w2 == 2:
                            l2, p2 = _read_varint(chunk, p2)
                            sub = chunk[p2 : p2 + l2]
                            p2 += l2
                            if f2 == 1:
                                wxid = sub.decode("utf-8", errors="ignore").strip()
                            elif f2 == 2:
                                disp = sub.decode("utf-8", errors="ignore").strip()
                        elif w2 == 0:
                            _, p2 = _read_varint(chunk, p2)
                        else:
                            break
                    if wxid and disp:
                        members[wxid] = disp
            elif wt == 0:
                _, pos = _read_varint(raw, pos)
            else:
                break
    except Exception:
        return members
    return members


def parse_message(
    local_type: int, raw_text: str, source_xml: str, my_wxid: str
) -> tuple[str, str, str, bool, bool]:
    inline_sender = ""
    body = raw_text
    m = re.match(r"^([a-zA-Z0-9_\-]+):\n(.*)$", raw_text, re.S)
    if m and (m.group(1).startswith("wxid_") or len(m.group(1)) <= 40):
        inline_sender, body = m.group(1), m.group(2)

    base_type = local_type & 0xFFFFFFFF
    high_type = (local_type >> 32) & 0xFFFFFFFF

    msg_type = "text"
    content = body.strip()

    if base_type == 1:
        msg_type = "text"
    elif base_type == 3:
        msg_type, content = "image", "[图片]"
    elif base_type == 34:
        msg_type, content = "voice", "[语音]"
    elif base_type == 43:
        msg_type, content = "video", "[视频]"
    elif base_type == 47:
        msg_type, content = "text", "[表情]"
    elif base_type == 49:
        if high_type == 19:
            msg_type, content = "forward", "[聊天记录]"
        else:
            msg_type, content = "link", "[卡片/附件]"
            try:
                root = ET.fromstring(body)
                app_el = root.find("appmsg")
                if app_el is not None:
                    atype = (app_el.findtext("type") or "").strip()
                    title = (app_el.findtext("title") or "").strip()
                    if atype == "6":
                        msg_type, content = "file", f"[文件] {title}"
                    elif atype == "19":
                        msg_type, content = "forward", f"[聊天记录] {title}"
                    elif atype in ("33", "36"):
                        msg_type, content = "miniprogram", f"[小程序] {title}"
                    elif atype == "57":
                        msg_type, content = "text", title or "[引用消息]"
                    elif atype == "5":
                        url = (app_el.findtext("url") or "").strip()
                        msg_type, content = "link", f"[链接] {title} {url}".strip()
                    elif atype == "62":
                        msg_type, content = "ignore", ""
                    elif title:
                        content = f"[附件:{atype}] {title}"
            except Exception:
                pass
    elif base_type == 10000:
        cleaned = re.sub(r"<[^>]+>", "", body).strip()
        if "拍了拍" in cleaned:
            msg_type, content = "ignore", ""
        else:
            msg_type, content = "text", cleaned

    at_me = False
    at_all = False
    if source_xml:
        m_at = re.search(r"<atuserlist>(.*?)</atuserlist>", source_xml, re.S)
        if m_at:
            at_tokens = {
                tok.strip()
                for tok in re.split(r"[,;\s]+", m_at.group(1))
                if tok.strip()
            }
            if my_wxid and my_wxid in at_tokens:
                at_me = True
            if "notify@all" in at_tokens:
                at_all = True
    if not at_all and "@所有人" in content:
        at_all = True

    return inline_sender, msg_type, content, at_me, at_all


def fetch_watched_groups(server_url: str, token: str) -> list[str]:
    if not token:
        raise RuntimeError("未配置 INGEST_TOKEN / WX_FW_TOKEN")
    r = requests.get(f"{server_url}/api/groups", headers={"x-token": token}, timeout=15)
    r.raise_for_status()
    return r.json().get("watched_groups", [])


def sync_once(
    db_dir: Path,
    key_map: dict[str, bytes],
    state_file: Path,
    server_url: str,
    token: str,
    watched: list[str],
    since_hours: int,
    dry_run: bool,
    stats_only: bool,
) -> int:
    my_wxid = db_dir.parent.name
    state = json.loads(state_file.read_text(encoding="utf-8")) if state_file.exists() else {}
    now_sec = int(time.time())
    last_ts = int(state.get("last_ts", now_sec - since_hours * 3600))
    query_since = max(0, last_ts - 300)

    collected: list[dict[str, Any]] = []
    max_ts = last_ts

    with tempfile.TemporaryDirectory(prefix="wx_fw_") as tmp:
        tmp_dir = Path(tmp)

        contact_src = db_dir / "contact" / "contact.db"
        contact_key = key_map.get("contact/contact.db")
        if not contact_key:
            raise RuntimeError("all_keys.json 中缺少 contact/contact.db 的密钥")
        contact_plain = tmp_dir / "contact.db"
        decrypt_db_with_wal(contact_src, contact_key, contact_plain)

        remark_map: dict[str, str] = {}
        nick_map: dict[str, str] = {}
        target_rooms: dict[str, str] = {}
        room_members: dict[str, dict[str, str]] = {}
        with closing(sqlite3.connect(contact_plain)) as conn:
            for uname, remark, nick, alias in conn.execute(
                "SELECT username, remark, nick_name, alias FROM contact"
            ):
                if not uname:
                    continue
                if remark and remark.strip():
                    remark_map[uname] = remark.strip()
                fallback = (nick or alias or uname).strip()
                if fallback:
                    nick_map[uname] = fallback
                display = remark_map.get(uname) or fallback
                if uname.endswith("@chatroom"):
                    for w in watched:
                        if w == display or w in display:
                            target_rooms[uname] = display
                            break

            if target_rooms:
                c_tables = {
                    r[0]
                    for r in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    )
                }
                if "chat_room" in c_tables:
                    placeholders = ",".join("?" for _ in target_rooms)
                    for room_uname, ext_buf in conn.execute(
                        f"SELECT username, ext_buffer FROM chat_room WHERE username IN ({placeholders})",
                        list(target_rooms.keys()),
                    ):
                        room_members[room_uname] = parse_chatroom_ext_buffer(ext_buf)

        if not target_rooms:
            print(f"[{datetime.now().strftime('%H:%M:%S')}] 未在 contact.db 中匹配到群聊：{watched}")
            return 0

        seen_keys: set[tuple[Any, str]] = set()
        for src_db in sorted((db_dir / "message").glob("message_*.db")):
            if not re.match(r"^message_\d+\.db$", src_db.name, re.IGNORECASE):
                continue
            rel = f"message/{src_db.name}".lower()
            enc_key = key_map.get(rel)
            if not enc_key:
                continue
            plain_db = tmp_dir / src_db.name
            decrypt_db_with_wal(src_db, enc_key, plain_db)

            with closing(sqlite3.connect(plain_db)) as conn:
                tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                name2id: dict[int, str] = {}
                if "Name2Id" in tables:
                    for rowid, uname in conn.execute("SELECT rowid, user_name FROM Name2Id"):
                        name2id[rowid] = uname

                for room_id, room_name in target_rooms.items():
                    tname = "Msg_" + hashlib.md5(room_id.encode("utf-8")).hexdigest()
                    if tname not in tables:
                        continue
                    sql = f"""
                    SELECT local_id, server_id, local_type, real_sender_id, create_time,
                           message_content, WCDB_CT_message_content, source, WCDB_CT_source
                    FROM "{tname}"
                    WHERE create_time > ?
                    ORDER BY create_time ASC
                    """
                    for lid, sid, ltype, rsid, ctime, mcontent, ct_mc, src_raw, ct_src in conn.execute(sql, (query_since,)):
                        dedup_key = (sid if sid else f"{src_db.name}:{lid}", room_id)
                        if dedup_key in seen_keys:
                            continue
                        seen_keys.add(dedup_key)

                        raw_text = maybe_decompress(mcontent, ct_mc)
                        source_xml = maybe_decompress(src_raw, ct_src)
                        inline_wxid, msg_type, content, at_me, at_all = parse_message(
                            ltype or 1, raw_text, source_xml, my_wxid
                        )
                        if not content or msg_type == "ignore":
                            continue

                        sender_wxid = name2id.get(rsid, "") or inline_wxid
                        sender_name = (
                            remark_map.get(sender_wxid)
                            or room_members.get(room_id, {}).get(sender_wxid)
                            or nick_map.get(sender_wxid)
                            or sender_wxid
                            or "未知成员"
                        )
                        ts_str = datetime.fromtimestamp(ctime).strftime("%Y-%m-%d %H:%M:%S")
                        collected.append(
                            {
                                "group_name": room_name,
                                "sender": sender_name,
                                "msg_type": msg_type,
                                "content": content,
                                "ts": ts_str,
                                "at_me": at_me,
                                "at_all": at_all,
                            }
                        )
                        if ctime > max_ts:
                            max_ts = ctime

    print(
        f"[{datetime.now().strftime('%H:%M:%S')}] 匹配群 {len(target_rooms)} 个，采集增量消息 {len(collected)} 条。"
    )
    if dry_run:
        if not stats_only:
            for item in collected[:10]:
                print(json.dumps(item, ensure_ascii=False))
        return len(collected)

    for i in range(0, len(collected), 100):
        batch = collected[i : i + 100]
        r = requests.post(
            f"{server_url}/ingest",
            json=batch,
            headers={"x-token": token},
            timeout=30,
        )
        r.raise_for_status()
        print(f"已推送 {len(batch)} 条 -> {r.json()}")

    new_cursor = max(max_ts, now_sec - 60)
    state_file.write_text(json.dumps({"last_ts": new_cursor}, indent=2), encoding="utf-8")
    return len(collected)


def main() -> None:
    ap = argparse.ArgumentParser(description="WeChat 4.2.x read-only collector")
    ap.add_argument("--db-dir", default="")
    ap.add_argument("--keys", default=str(DEFAULT_KEYS_FILE))
    ap.add_argument("--state-file", default=str(DEFAULT_STATE_FILE))
    ap.add_argument("--since-hours", type=int, default=24, help="首次运行时回溯小时数")
    ap.add_argument("--no-wait", action="store_true", help="跳过回填静默等待")
    ap.add_argument("--dry-run", action="store_true", help="仅本地测试，不推送到云端")
    ap.add_argument("--stats-only", action="store_true", help="dry-run 时只打印统计数量不打印消息内容")
    ap.add_argument("--groups", default="", help="临时指定群名（逗号分隔），覆盖云端列表")
    ap.add_argument("--interval", type=int, default=0, help="轮询间隔秒数（0 表示执行一次后退出）")
    args = ap.parse_args()

    keys_path = Path(args.keys)
    state_file = Path(args.state_file)
    db_dir = auto_find_db_dir(keys_path, args.db_dir)
    key_map = load_key_map(keys_path)
    server_url = get_server_url()
    token = get_ingest_token()

    if not args.no_wait:
        print("等待微信回填落盘稳定（15s 无变化）...")
        wait_backfill_stable(db_dir, quiet_sec=15)

    while True:
        try:
            watched = (
                [g.strip() for g in args.groups.split(",") if g.strip()]
                if args.groups
                else fetch_watched_groups(server_url, token)
            )
            if not watched:
                print("监控群列表为空。")
            else:
                sync_once(
                    db_dir=db_dir,
                    key_map=key_map,
                    state_file=state_file,
                    server_url=server_url,
                    token=token,
                    watched=watched,
                    since_hours=args.since_hours,
                    dry_run=args.dry_run,
                    stats_only=args.stats_only,
                )
        except Exception as exc:  # noqa: BLE001
            print(f"[{datetime.now().strftime('%H:%M:%S')}] 同步异常: {exc}")
            if args.interval <= 0:
                raise

        if args.interval <= 0:
            break
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
