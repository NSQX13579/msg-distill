"""Read-only WeChat group message dehydration & tiered firewall MVP."""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import logging
import os
import re
import smtplib
import sqlite3
import subprocess
import sys
import threading
from contextlib import asynccontextmanager, closing
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Optional, Union
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger
from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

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

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("wx_firewall")

try:
    SHANGHAI_TZ: Any = ZoneInfo("Asia/Shanghai")
except ZoneInfoNotFoundError:
    SHANGHAI_TZ = timezone(timedelta(hours=8))

NON_TEXT_TYPES = {"image", "file", "forward", "link", "voice", "video", "miniprogram"}
NON_TEXT_RE = re.compile(r"\[(图片|文件|聊天记录|链接|语音|视频|小程序)\]")
DIGEST_TIME_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
PEAK_WINDOW_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)-([01]\d|2[0-3]):([0-5]\d)$")
DAILY_DIGEST_JOB_ID = "daily_digest"

# DeepSeek official peak hours in Beijing Time (UTC+8), Mon-Fri; weekends & all other hours are 50% off-peak
DEFAULT_PEAK_WINDOWS = ["09:00-12:00", "14:00-18:00"]


def now_shanghai() -> datetime:
    """Return current timezone-aware datetime in Asia/Shanghai."""
    return datetime.now(SHANGHAI_TZ)

DEFAULT_HIGH_RISK_KW = [
    "违纪",
    "处分",
    "通报",
    "警告",
    "记过",
    "取消资格",
    "约谈",
    "退学",
    "留校察看",
    "签字",
    "保证书",
    "检讨",
    "问责",
    "追责",
    "全院通报",
    "严肃处理",
    "后果自负",
    "法律责任",
    "自愿放弃",
    "知情书",
    "承诺书",
    "不签视为",
    "一票否决",
    "末位淘汰",
    "自愿加班",
    "降薪",
    "劝退",
    "待岗",
    "扣款",
    "绩效怎么",
    "敬畏心",
    "负重前行",
    "公开点名",
    "腾位置",
    "混日子",
    "脑子",
    "废物",
    "蠢",
    "滚",
    "请不动",
    "大爷",
]

DEFAULT_URGENT_KW = [
    "紧急",
    "立刻",
    "立即",
    "马上",
    "今天",
    "今日",
    "今晚",
    "点前",
    "小时内",
    "分钟内",
    "截止",
    "逾期",
    "抓紧",
    "务必",
    "最后期限",
    "DDL",
]

_DIGEST_LOCK = threading.Lock()


def get_data_dir() -> Path:
    return Path(os.getenv("WX_FW_DATA_DIR", str(BASE_DIR / "data")))


def get_db_path() -> Path:
    return get_data_dir() / "messages.db"


def get_config_path() -> Path:
    return get_data_dir() / "config.json"


def get_evidence_dir() -> Path:
    return get_data_dir() / "evidence"


def ensure_data_dirs() -> None:
    get_data_dir().mkdir(parents=True, exist_ok=True)
    get_evidence_dir().mkdir(parents=True, exist_ok=True)


def _split_csv_list(raw: Any) -> list[str]:
    if isinstance(raw, list):
        items = [str(x).strip() for x in raw]
    elif isinstance(raw, str):
        items = [x.strip() for x in re.split(r"[,，\n\r]+", raw)]
    else:
        items = []
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _parse_bool(raw: Any, default: bool) -> bool:
    if raw is None:
        return default
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, (int, float)):
        return bool(raw)
    text = str(raw).strip().lower()
    if text in {"1", "true", "yes", "on"}:
        return True
    if text in {"0", "false", "no", "off"}:
        return False
    return default


def default_config() -> dict[str, Any]:
    return {
        "watched_groups": _split_csv_list(os.getenv("WATCHED_GROUPS", "")),
        "vip_senders": _split_csv_list(os.getenv("VIP_SENDERS", "")),
        "high_risk_kw": list(DEFAULT_HIGH_RISK_KW),
        "urgent_kw": list(DEFAULT_URGENT_KW),
        "digest_time": "22:00",
        "off_peak_only": _parse_bool(os.getenv("OFF_PEAK_ONLY"), True),
        "peak_windows": list(DEFAULT_PEAK_WINDOWS),
        "peak_weekdays_only": True,
        "user_email": os.getenv("USER_EMAIL", "").strip(),
        "dida_email": os.getenv("DIDA_EMAIL", "").strip(),
    }


def _normalize_config(raw: dict[str, Any]) -> dict[str, Any]:
    defaults = default_config()
    digest_time = str(raw.get("digest_time", defaults["digest_time"])).strip()
    if not DIGEST_TIME_RE.match(digest_time):
        raise ValueError("digest_time must be in HH:MM 24-hour format (e.g. 22:00)")

    peak_windows = _split_csv_list(
        raw["peak_windows"] if "peak_windows" in raw else defaults["peak_windows"]
    )
    for win in peak_windows:
        if not PEAK_WINDOW_RE.match(win):
            raise ValueError(
                f"Invalid peak window '{win}'; expected HH:MM-HH:MM (e.g. 09:00-12:00)"
            )

    return {
        "watched_groups": _split_csv_list(
            raw["watched_groups"] if "watched_groups" in raw else defaults["watched_groups"]
        ),
        "vip_senders": _split_csv_list(
            raw["vip_senders"] if "vip_senders" in raw else defaults["vip_senders"]
        ),
        "high_risk_kw": _split_csv_list(
            raw["high_risk_kw"] if "high_risk_kw" in raw else defaults["high_risk_kw"]
        ),
        "urgent_kw": _split_csv_list(
            raw["urgent_kw"] if "urgent_kw" in raw else defaults["urgent_kw"]
        ),
        "digest_time": digest_time,
        "off_peak_only": _parse_bool(
            raw.get("off_peak_only"), defaults["off_peak_only"]
        ),
        "peak_windows": peak_windows,
        "peak_weekdays_only": _parse_bool(
            raw.get("peak_weekdays_only"), defaults["peak_weekdays_only"]
        ),
        "user_email": str(raw.get("user_email", defaults["user_email"]) or "").strip(),
        "dida_email": str(raw.get("dida_email", defaults["dida_email"]) or "").strip(),
    }


def is_off_peak_time(config: dict[str, Any], now: Optional[datetime] = None) -> bool:
    """Return True when current Asia/Shanghai time falls in off-peak (low-price) hours."""
    current = now or now_shanghai()
    if current.tzinfo is None:
        current = current.replace(tzinfo=SHANGHAI_TZ)
    else:
        current = current.astimezone(SHANGHAI_TZ)

    if config.get("peak_weekdays_only", True) and current.weekday() >= 5:
        return True

    cur_min = current.hour * 60 + current.minute
    for win in config.get("peak_windows", []):
        match = PEAK_WINDOW_RE.match(str(win).strip())
        if not match:
            continue
        start = int(match.group(1)) * 60 + int(match.group(2))
        end = int(match.group(3)) * 60 + int(match.group(4))
        if start < end and start <= cur_min < end:
            return False
        if start > end and (cur_min >= start or cur_min < end):
            return False
    return True


def save_config(cfg: dict[str, Any]) -> dict[str, Any]:
    ensure_data_dirs()
    normalized = _normalize_config(cfg)
    config_path = get_config_path()
    tmp_path = config_path.with_suffix(".json.tmp")
    tmp_path.write_text(
        json.dumps(normalized, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    os.replace(tmp_path, config_path)
    return normalized


def load_config() -> dict[str, Any]:
    ensure_data_dirs()
    config_path = get_config_path()
    if not config_path.exists():
        return save_config(default_config())
    raw = json.loads(config_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        return save_config(default_config())
    defaults = default_config()
    merged = {**defaults, **raw}
    return _normalize_config(merged)


def get_db_connection() -> sqlite3.Connection:
    ensure_data_dirs()
    conn = sqlite3.connect(get_db_path(), timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    return conn


def init_db() -> None:
    with closing(get_db_connection()) as conn:
        with conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    msg_hash TEXT UNIQUE NOT NULL,
                    group_name TEXT NOT NULL,
                    sender TEXT NOT NULL,
                    msg_type TEXT NOT NULL,
                    content TEXT NOT NULL,
                    ts TEXT NOT NULL,
                    at_me INTEGER NOT NULL DEFAULT 0,
                    at_all INTEGER NOT NULL DEFAULT 0,
                    is_vip INTEGER NOT NULL DEFAULT 0,
                    is_non_text INTEGER NOT NULL DEFAULT 0,
                    never_drop INTEGER NOT NULL DEFAULT 0,
                    processed INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            cols = {r[1] for r in conn.execute("PRAGMA table_info(messages)").fetchall()}
            if "at_all" not in cols:
                conn.execute(
                    "ALTER TABLE messages ADD COLUMN at_all INTEGER NOT NULL DEFAULT 0"
                )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_messages_processed ON messages(processed)"
            )


def _check_token(candidate: Optional[str]) -> None:
    expected = os.getenv("INGEST_TOKEN", "").strip()
    if not expected:
        raise HTTPException(status_code=500, detail="INGEST_TOKEN is not configured")
    if not candidate or not hmac.compare_digest(candidate.strip(), expected):
        raise HTTPException(status_code=401, detail="Invalid or missing token")


def verify_token(x_token: Optional[str] = Header(default=None, alias="x-token")) -> str:
    _check_token(x_token)
    return x_token or ""


def extract_json_object(raw_text: str) -> dict[str, Any]:
    """Parse a JSON object from model output, with markdown fence and brace regex fallbacks."""
    text = (raw_text or "").strip()
    if not text:
        raise ValueError("Model returned empty response")

    candidates = [text]
    fence_match = re.search(r"```(?:json)?\s*([\s\S]*?)\s*```", text, re.IGNORECASE)
    if fence_match:
        candidates.append(fence_match.group(1).strip())

    brace_match = re.search(r"\{[\s\S]*\}", text)
    if brace_match:
        candidates.append(brace_match.group(0).strip())

    for candidate in candidates:
        try:
            parsed = json.loads(candidate)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            continue

    raise ValueError(f"Failed to parse JSON object from model output: {text[:240]}")


def resolve_llm_settings() -> dict[str, str]:
    """Resolve OpenAI-compatible LLM settings; defaults to DeepSeek with optional Gemini fallback."""
    explicit_provider = os.getenv("LLM_PROVIDER", "").strip().lower()
    if explicit_provider:
        provider = explicit_provider
    elif (
        os.getenv("GEMINI_API_KEY", "").strip()
        and not os.getenv("LLM_API_KEY", "").strip()
        and not os.getenv("DEEPSEEK_API_KEY", "").strip()
    ):
        provider = "gemini"
    else:
        provider = "deepseek"

    if provider == "gemini":
        api_key = (os.getenv("LLM_API_KEY") or os.getenv("GEMINI_API_KEY") or "").strip()
        base_url = (
            os.getenv("LLM_BASE_URL")
            or "https://generativelanguage.googleapis.com/v1beta/openai/"
        ).strip()
        model = (os.getenv("LLM_MODEL") or os.getenv("GEMINI_MODEL") or "gemini-2.5-flash").strip()
        proxy = (os.getenv("LLM_PROXY") or os.getenv("GEMINI_PROXY") or "").strip()
    else:
        api_key = (os.getenv("LLM_API_KEY") or os.getenv("DEEPSEEK_API_KEY") or "").strip()
        base_url = (os.getenv("LLM_BASE_URL") or "https://api.deepseek.com").strip()
        model = (os.getenv("LLM_MODEL") or os.getenv("DEEPSEEK_MODEL") or "deepseek-flash").strip()
        proxy = (os.getenv("LLM_PROXY") or "").strip()

    return {
        "provider": provider,
        "api_key": api_key,
        "base_url": base_url,
        "model": model,
        "proxy": proxy,
    }


_LLM_SUBPROCESS_SCRIPT = """
import json, sys
import httpx
from openai import OpenAI

payload = json.loads(sys.stdin.read())
cfg = payload["cfg"]
client_kwargs = {"timeout": 60.0}
if cfg.get("proxy"):
    client_kwargs["proxy"] = cfg["proxy"]

with httpx.Client(**client_kwargs) as http_client:
    client = OpenAI(
        api_key=cfg["api_key"],
        base_url=cfg["base_url"],
        http_client=http_client,
    )
    resp = client.chat.completions.create(
        model=cfg["model"],
        temperature=0.1,
        response_format={"type": "json_object"},
        messages=[
            {"role": "system", "content": payload["system_prompt"]},
            {"role": "user", "content": payload["user_prompt"]},
        ],
    )

content = ""
if resp.choices and resp.choices[0].message:
    content = resp.choices[0].message.content or ""
sys.stdout.write(content)
"""


def call_llm_json(system_prompt: str, user_prompt: str) -> dict[str, Any]:
    """Call OpenAI-compatible LLM API in a short-lived worker to keep daemon RSS under 50 MiB."""
    cfg = resolve_llm_settings()
    if not cfg["api_key"]:
        raise RuntimeError(
            f"API key is not configured for provider '{cfg['provider']}' "
            "(set LLM_API_KEY or DEEPSEEK_API_KEY / GEMINI_API_KEY)"
        )

    payload = json.dumps(
        {"cfg": cfg, "system_prompt": system_prompt, "user_prompt": user_prompt},
        ensure_ascii=False,
    )
    proc = subprocess.run(
        [sys.executable, "-c", _LLM_SUBPROCESS_SCRIPT],
        input=payload,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=90,
        check=False,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "unknown error").strip()
        raise RuntimeError(f"LLM call failed (exit {proc.returncode}): {err[:400]}")

    return extract_json_object(proc.stdout)


call_gemini_json = call_llm_json


def _build_email(
    to_addr: str,
    from_addr: str,
    subject: str,
    body: str,
    subtype: str = "plain",
) -> EmailMessage:
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = from_addr
    msg["To"] = to_addr
    msg.set_content(body, subtype=subtype, charset="utf-8")
    return msg


def _send_emails(messages_to_send: list[EmailMessage]) -> int:
    if not messages_to_send:
        return 0
    smtp_host = os.getenv("SMTP_HOST", "").strip()
    smtp_port_raw = os.getenv("SMTP_PORT", "").strip()
    smtp_user = os.getenv("SMTP_USER", "").strip()
    smtp_pass = os.getenv("SMTP_PASS", "").strip()

    if not (smtp_host and smtp_port_raw and smtp_user and smtp_pass):
        raise RuntimeError(
            "SMTP_HOST, SMTP_PORT, SMTP_USER, and SMTP_PASS must be configured to send email"
        )
    smtp_port = int(smtp_port_raw)

    sent_count = 0
    with smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=30) as server:
        server.login(smtp_user, smtp_pass)
        for msg in messages_to_send:
            server.send_message(msg)
            sent_count += 1
    return sent_count


def _format_dida_subject(deadline: str, action: str, group_name: str) -> str:
    clean_deadline = str(deadline or "").strip()
    if clean_deadline in {"无", "无明确截止时间", "暂无", "None", "none", "N/A"}:
        clean_deadline = ""
    clean_action = str(action or "").strip() or "查看群通知"
    clean_group = str(group_name or "").strip() or "微信群"
    parts = [p for p in (clean_deadline, clean_action, f"#{clean_group}") if p]
    return " ".join(parts)


def _append_evidence(record: dict[str, Any]) -> None:
    ensure_data_dirs()
    month_name = now_shanghai().strftime("%Y-%m")
    evidence_file = get_evidence_dir() / f"{month_name}.jsonl"
    with evidence_file.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")


def _send_instant_urgent_alert(
    config: dict[str, Any],
    msg_obj: dict[str, Any],
    verdict: dict[str, Any],
) -> int:
    smtp_user = os.getenv("SMTP_USER", "").strip()
    user_email = config.get("user_email", "").strip()
    dida_email = config.get("dida_email", "").strip()
    if not (user_email or dida_email):
        return 0

    deadline = str(verdict.get("deadline") or "今日/数小时内").strip()
    action = str(verdict.get("action") or msg_obj["content"][:80]).strip()
    reason = str(verdict.get("reason") or "命中高优紧急条件").strip()
    group_name = msg_obj["group_name"]
    sender = msg_obj["sender"]

    emails: list[EmailMessage] = []
    if user_email:
        html_body = (
            "<html><body style='font-family:sans-serif;line-height:1.6;color:#111;'>"
            "<h2 style='color:#c62828;'>【即时三级告警】硬截止紧急事项</h2>"
            f"<p><strong>群名：</strong>{html.escape(group_name)}</p>"
            f"<p><strong>发送人：</strong>{html.escape(sender)}</p>"
            f"<p><strong>截止时间：</strong><span style='color:#c62828;font-weight:bold;'>{html.escape(deadline)}</span></p>"
            f"<p><strong>核心动作：</strong>{html.escape(action)}</p>"
            f"<p><strong>判定依据：</strong>{html.escape(reason)}</p>"
            f"<hr><p style='color:#555;font-size:13px;'><strong>原始记录：</strong>{html.escape(msg_obj['content'])}</p>"
            "</body></html>"
        )
        emails.append(
            _build_email(
                to_addr=user_email,
                from_addr=smtp_user,
                subject=f"[三级紧急] {deadline} {action} #{group_name}",
                body=html_body,
                subtype="html",
            )
        )

    if dida_email:
        dida_subject = _format_dida_subject(deadline, action, group_name)
        dida_body = (
            f"发送人: {sender}\n"
            f"截止时间: {deadline}\n"
            f"判定依据: {reason}\n"
            f"原始内容: {msg_obj['content']}\n"
        )
        emails.append(
            _build_email(
                to_addr=dida_email,
                from_addr=smtp_user,
                subject=dida_subject,
                body=dida_body,
                subtype="plain",
            )
        )

    return _send_emails(emails)


def _parse_ts_epoch(ts_str: str) -> Optional[float]:
    raw = str(ts_str or "").strip()
    if not raw:
        return None
    try:
        return float(raw)
    except ValueError:
        pass
    try:
        dt = datetime.fromisoformat(raw.replace(" ", "T"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=SHANGHAI_TZ)
        return dt.timestamp()
    except ValueError:
        return None


def _fetch_recent_group_context(
    conn: sqlite3.Connection,
    group_name: str,
    current_msg_id: int,
    current_ts: str,
    limit: int = 10,
    max_age_sec: int = 1800,
) -> list[dict[str, Any]]:
    """Fetch up to `limit` recent preceding messages in the same group in chronological order."""
    if not current_msg_id or current_msg_id <= 1:
        return []
    rows = conn.execute(
        """
        SELECT id, sender, msg_type, content, ts
        FROM messages
        WHERE group_name = ? AND id < ?
        ORDER BY id DESC
        LIMIT ?
        """,
        (group_name, current_msg_id, limit),
    ).fetchall()
    cur_epoch = _parse_ts_epoch(current_ts)
    result: list[dict[str, Any]] = []
    for r in reversed(rows):
        row_epoch = _parse_ts_epoch(r["ts"])
        if cur_epoch is not None and row_epoch is not None:
            if cur_epoch - row_epoch > max_age_sec:
                continue
        result.append(dict(r))
    return result


def _verify_instant_tier3(
    msg_obj: dict[str, Any],
    matched_urgent: list[str],
    context_rows: Optional[list[dict[str, Any]]] = None,
    allow_more_context: bool = False,
) -> dict[str, Any]:
    now_str = now_shanghai().strftime("%Y-%m-%d %H:%M %Z")
    expand_rule = (
        "如果当前消息明显引用了更早的通知或文件（如'看上面/按刚才通知'）且所给上下文中仍缺失关键动作或截止时间，"
        "可置 \"needs_more_context\": true 请求扩大上下文复核一次；否则必须置 \"needs_more_context\": false。"
        if allow_more_context
        else "这是完整上下文，请务必给出最终判定，并置 \"needs_more_context\": false。"
    )
    system_prompt = (
        "你是极度冷静的高校通知筛选防火墙。你的唯一任务是判断一条微信群消息是否属于"
        "『当天或数小时内硬截止的三级紧急事项』（例如今天/今晚/几小时内必须提交、签到、确认、答辩或处理，"
        "否则会错失机会或产生实质后果）。注意：群聊中常有人滥用 @所有人，@所有人 本身不代表紧急，纯寒暄/废话/非当天截止一律判 false。"
        "请剥离情绪化催促、感叹号和官腔，结合前序上下文（如有）仅基于客观时间线判断。"
        f"{expand_rule}"
        "必须只输出 JSON 对象，格式为："
        '{"is_urgent_tier3": true/false, "needs_more_context": false, "deadline": "截止时间或无", "action": "去情绪单行具体动作", "reason": "简短客观理由"}'
    )
    ctx_block = ""
    if context_rows:
        ctx_lines = [
            f"- [{r['ts']}] {r['sender']} ({r['msg_type']}): {r['content']}"
            for r in context_rows
        ]
        ctx_block = "同群前序参考消息（仅用于补全前因后果）：\n" + "\n".join(ctx_lines) + "\n\n"
    user_prompt = (
        f"当前时间: {now_str}\n"
        f"{ctx_block}"
        f"当前待判定消息：\n"
        f"群名: {msg_obj['group_name']}\n"
        f"发送人: {msg_obj['sender']} (is_vip={bool(msg_obj['is_vip'])})\n"
        f"单独@我: {bool(msg_obj['at_me'])} | @所有人: {bool(msg_obj.get('at_all', False))}\n"
        f"消息类型: {msg_obj['msg_type']}\n"
        f"命中紧急词: {', '.join(matched_urgent)}\n"
        f"正文: {msg_obj['content']}"
    )
    return call_llm_json(system_prompt, user_prompt)


def _safe_int(val: Any) -> Optional[int]:
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def _render_digest_html(
    date_label: str,
    total_count: int,
    tier_3: list[dict[str, Any]],
    tier_2: list[dict[str, Any]],
    fallback_items: list[dict[str, Any]],
    dropped_ids: list[int],
) -> str:
    parts = [
        "<html><body style='font-family:-apple-system,BlinkMacSystemFont,sans-serif;line-height:1.6;color:#1f2937;max-width:720px;margin:0 auto;padding:16px;'>",
        f"<h2 style='margin-bottom:4px;'>微信群消息脱水日报 ({html.escape(date_label)})</h2>",
        f"<p style='color:#6b7280;font-size:13px;margin-top:0;'>本批共处理 {total_count} 条消息 ｜ 三级红线 {len(tier_3)} 条 ｜ 二级待办 {len(tier_2)} 条 ｜ 兜底捞回 {len(fallback_items)} 条 ｜ 过滤噪音 {len(dropped_ids)} 条</p>",
    ]

    parts.append("<h3 style='color:#b91c1c;border-bottom:2px solid #fecaca;padding-bottom:4px;'>【三级 · 高风险 / 强制 / @我】</h3>")
    if tier_3:
        parts.append("<ul style='padding-left:20px;'>")
        for item in tier_3:
            summary = html.escape(str(item.get("summary") or item.get("action") or ""))
            deadline = html.escape(str(item.get("deadline") or ""))
            attachment = html.escape(str(item.get("attachment") or ""))
            group_name = html.escape(str(item.get("group_name") or ""))
            sender = html.escape(str(item.get("sender") or ""))
            meta = f"[{group_name} / {sender}]"
            extra = " ".join(x for x in (f"截止:{deadline}" if deadline else "", f"附件:{attachment}" if attachment else "") if x)
            parts.append(
                f"<li style='color:#b91c1c;margin-bottom:8px;'><strong>{meta}</strong> {summary}"
                + (f" <span style='color:#7f1d1d;font-size:13px;'>({extra})</span>" if extra else "")
                + "</li>"
            )
        parts.append("</ul>")
    else:
        parts.append("<p style='color:#6b7280;font-size:14px;'>今日无三级高风险或强制事项。</p>")

    parts.append("<h3 style='color:#1d4ed8;border-bottom:2px solid #bfdbfe;padding-bottom:4px;'>【二级 · 去情绪待办与通知】</h3>")
    if tier_2:
        parts.append("<ul style='padding-left:20px;'>")
        for item in tier_2:
            line = str(item.get("line") or "").strip()
            if not line:
                deadline = str(item.get("deadline") or "无明确截止").strip()
                action = str(item.get("action") or "").strip()
                attachment = str(item.get("attachment") or "无").strip()
                line = f"[{deadline}] + [{action}] + [{attachment}]"
            group_name = html.escape(str(item.get("group_name") or ""))
            sender = html.escape(str(item.get("sender") or ""))
            parts.append(
                f"<li style='margin-bottom:6px;'><strong>[{group_name} / {sender}]</strong> {html.escape(line)}</li>"
            )
        parts.append("</ul>")
    else:
        parts.append("<p style='color:#6b7280;font-size:14px;'>今日无二级待办事项。</p>")

    if fallback_items:
        parts.append(
            "<h3 style='color:#b45309;border-bottom:2px solid #fde68a;padding-bottom:4px;'>【硬底线兜底 · 关键人/非纯文本防漏】</h3>"
        )
        parts.append("<ul style='padding-left:20px;'>")
        for row in fallback_items:
            reasons = []
            if row["is_vip"]:
                reasons.append("白名单关键人")
            if row["is_non_text"]:
                reasons.append("非纯文本/文件")
            if row["at_me"]:
                reasons.append("@我")
            tag = " / ".join(reasons) or "硬底线"
            parts.append(
                "<li style='margin-bottom:8px;background:#fffbeb;padding:6px 8px;border-left:3px solid #f59e0b;'>"
                f"<strong>[{html.escape(row['group_name'])} / {html.escape(row['sender'])}]</strong> "
                f"<span style='color:#92400e;font-size:12px;'>({html.escape(tag)} · #{row['id']})</span><br>"
                f"{html.escape(row['content'])}"
                "</li>"
            )
        parts.append("</ul>")

    parts.append("</body></html>")
    return "".join(parts)


def run_daily_digest(force: bool = False) -> dict[str, Any]:
    """Batch process unprocessed messages through LLM, apply anti-drop fallback, and send emails."""
    if not _DIGEST_LOCK.acquire(blocking=False):
        return {"status": "skipped", "reason": "digest_already_running", "processed_count": 0}

    try:
        config = load_config()
        if config.get("off_peak_only", True) and not force and not is_off_peak_time(config):
            return {
                "status": "deferred",
                "reason": "peak_pricing_window",
                "current_time": now_shanghai().strftime("%Y-%m-%d %H:%M"),
                "peak_windows": config.get("peak_windows", []),
                "processed_count": 0,
                "hint": "Use ?force=true to override",
            }

        with closing(get_db_connection()) as conn:
            rows = conn.execute(
                """
                SELECT id, msg_hash, group_name, sender, msg_type, content, ts,
                       at_me, at_all, is_vip, is_non_text, never_drop
                FROM messages
                WHERE processed = 0
                ORDER BY id ASC
                """
            ).fetchall()

        if not rows:
            return {
                "status": "skipped",
                "reason": "no_unprocessed_messages",
                "processed_count": 0,
            }

        row_dicts = [dict(r) for r in rows]
        by_id = {r["id"]: r for r in row_dicts}

        system_prompt = (
            "你是一个冷静、客观、极简的微信群消息『情绪脱水』助手。\n"
            "任务：读取以下未处理的微信群消息列表，彻底剥离所有官腔、感叹号、情绪化施压、威胁催促和寒暄废话，"
            "将其分级压缩为纯客观信息 JSON。\n"
            "分级标准：\n"
            "1. tier_3（高风险/越界/强制/单独@我）：涉及违纪处分通报、强制全员签字、必须本人到场或明确点名 @我(at_me=true) 的硬性要求。\n"
            "2. tier_2（普通事务通知/待办）：压缩为严格的单行客观指令 `[截止时间] + [具体动作] + [文件/链接]`（无文件则写无）。\n"
            "3. dropped_ids（纯噪音水群）：如'收到'、'谢谢老师'、拍一拍、寒暄祝福、表情包闲聊等无实质任务信息消息的 id 列表。\n"
            "重要判别与合并规则：\n"
            "- 群聊中常有人滥用 @所有人（at_all=true），@所有人 不代表高优先级或强制要求！请无视 @所有人 的形式，仅看正文客观内容：若只是寒暄/废话/无明确动作，照常放入 dropped_ids；若确有事务待办，按客观程度放入 tier_2 或 tier_3。\n"
            "- 同群同一发送人对同一件事的连续补充或更正（例如先发长通知，后补一句“截止日期已经修改了，大家可以上传了”），请**合并成 1 条**放在 tier_2（或 tier_3），并在该条目里附上 `\"merged_ids\": [相关id列表]`，不要拆成两条重复待办！\n"
            "- 注意：不要遗漏关键人(is_vip=true)、非纯文本(is_non_text=true)或单独 @我(at_me=true) 的重要消息。\n"
            "必须只输出严格 JSON 对象，格式如下：\n"
            "{\n"
            '  "tier_3": [{"id": 1, "merged_ids": [1], "group_name": "...", "sender": "...", "deadline": "...", "action": "...", "attachment": "...", "summary": "..."}],\n'
            '  "tier_2": [{"id": 2, "merged_ids": [2, 3], "group_name": "...", "sender": "...", "deadline": "...", "action": "...", "attachment": "...", "line": "[截止时间] + [具体动作] + [文件/链接]"}],\n'
            '  "dropped_ids": [4, 5]\n'
            "}"
        )

        formatted_msgs = [
            {
                "id": r["id"],
                "group_name": r["group_name"],
                "sender": r["sender"],
                "msg_type": r["msg_type"],
                "ts": r["ts"],
                "at_me": bool(r["at_me"]),
                "at_all": bool(r.get("at_all", 0)),
                "is_vip": bool(r["is_vip"]),
                "is_non_text": bool(r["is_non_text"]),
                "content": r["content"],
            }
            for r in row_dicts
        ]
        user_prompt = json.dumps(formatted_msgs, ensure_ascii=False, indent=2)
        parsed = call_llm_json(system_prompt, user_prompt)

        raw_tier_3 = parsed.get("tier_3") if isinstance(parsed.get("tier_3"), list) else []
        raw_tier_2 = parsed.get("tier_2") if isinstance(parsed.get("tier_2"), list) else []
        raw_dropped = parsed.get("dropped_ids") if isinstance(parsed.get("dropped_ids"), list) else []

        tier_3: list[dict[str, Any]] = []
        tier_2: list[dict[str, Any]] = []
        covered_ids: set[int] = set()

        def _mark_covered(item_obj: dict[str, Any]) -> tuple[Optional[int], Optional[dict[str, Any]]]:
            mid = _safe_int(item_obj.get("id"))
            src = by_id.get(mid) if mid is not None else None
            if mid is not None and src is not None:
                covered_ids.add(mid)
            if isinstance(item_obj.get("merged_ids"), list):
                for extra_raw in item_obj["merged_ids"]:
                    extra_id = _safe_int(extra_raw)
                    if extra_id is not None and extra_id in by_id:
                        covered_ids.add(extra_id)
            return mid, src

        for item in raw_tier_3:
            if not isinstance(item, dict):
                continue
            mid, src = _mark_covered(item)
            normalized_item = {
                "id": mid,
                "group_name": str(item.get("group_name") or (src["group_name"] if src else "")),
                "sender": str(item.get("sender") or (src["sender"] if src else "")),
                "deadline": str(item.get("deadline") or "").strip(),
                "action": str(item.get("action") or item.get("summary") or "").strip(),
                "attachment": str(item.get("attachment") or "").strip(),
                "summary": str(item.get("summary") or item.get("action") or "").strip(),
            }
            tier_3.append(normalized_item)

        for item in raw_tier_2:
            if not isinstance(item, dict):
                continue
            mid, src = _mark_covered(item)
            deadline = str(item.get("deadline") or "").strip()
            action = str(item.get("action") or "").strip()
            attachment = str(item.get("attachment") or "无").strip()
            line = str(item.get("line") or "").strip()
            if not line and action:
                line = f"[{deadline or '无明确截止'}] + [{action}] + [{attachment or '无'}]"
            if not action and line:
                action = line
            normalized_item = {
                "id": mid,
                "group_name": str(item.get("group_name") or (src["group_name"] if src else "")),
                "sender": str(item.get("sender") or (src["sender"] if src else "")),
                "deadline": deadline,
                "action": action,
                "attachment": attachment,
                "line": line,
            }
            tier_2.append(normalized_item)

        # Hard anti-drop safety net for any never_drop=1 message missed by the LLM
        fallback_items: list[dict[str, Any]] = []
        for r in row_dicts:
            if r["never_drop"] == 1 and r["id"] not in covered_ids:
                fallback_items.append(r)

        fallback_ids = {r["id"] for r in fallback_items}
        dropped_ids: list[int] = []
        for raw_id in raw_dropped:
            mid = _safe_int(raw_id)
            if mid is not None and mid in by_id and mid not in covered_ids and mid not in fallback_ids:
                if mid not in dropped_ids:
                    dropped_ids.append(mid)

        date_label = now_shanghai().strftime("%Y-%m-%d")
        smtp_user = os.getenv("SMTP_USER", "").strip()
        user_email = config.get("user_email", "").strip()
        dida_email = config.get("dida_email", "").strip()

        emails_to_send: list[EmailMessage] = []
        if user_email:
            digest_html = _render_digest_html(
                date_label=date_label,
                total_count=len(row_dicts),
                tier_3=tier_3,
                tier_2=tier_2,
                fallback_items=fallback_items,
                dropped_ids=dropped_ids,
            )
            emails_to_send.append(
                _build_email(
                    to_addr=user_email,
                    from_addr=smtp_user,
                    subject=f"微信群脱水日报 {date_label} (三级:{len(tier_3)} 二级:{len(tier_2)} 兜底:{len(fallback_items)})",
                    body=digest_html,
                    subtype="html",
                )
            )

        if dida_email:
            for item in tier_3 + tier_2:
                dida_subject = _format_dida_subject(
                    item.get("deadline", ""),
                    item.get("action", ""),
                    item.get("group_name", ""),
                )
                dida_body = (
                    f"群名: {item.get('group_name', '')}\n"
                    f"发送人: {item.get('sender', '')}\n"
                    f"截止时间: {item.get('deadline', '') or '无'}\n"
                    f"具体动作: {item.get('action', '')}\n"
                    f"文件/链接: {item.get('attachment', '') or '无'}\n"
                )
                emails_to_send.append(
                    _build_email(
                        to_addr=dida_email,
                        from_addr=smtp_user,
                        subject=dida_subject,
                        body=dida_body,
                        subtype="plain",
                    )
                )

        emails_sent = _send_emails(emails_to_send)

        batch_ids = [r["id"] for r in row_dicts]
        placeholders = ",".join("?" for _ in batch_ids)
        with closing(get_db_connection()) as conn:
            with conn:
                conn.execute(
                    f"UPDATE messages SET processed = 1 WHERE id IN ({placeholders})",
                    batch_ids,
                )

        return {
            "status": "ok",
            "processed_count": len(batch_ids),
            "tier_3": tier_3,
            "tier_2": tier_2,
            "fallback_items": [
                {
                    "id": r["id"],
                    "group_name": r["group_name"],
                    "sender": r["sender"],
                    "content": r["content"],
                }
                for r in fallback_items
            ],
            "dropped_ids": dropped_ids,
            "emails_sent": emails_sent,
        }
    finally:
        _DIGEST_LOCK.release()


scheduler = BackgroundScheduler(timezone=SHANGHAI_TZ)


def reschedule_daily_digest(digest_time: str) -> Optional[str]:
    match = DIGEST_TIME_RE.match(digest_time.strip())
    if not match:
        raise ValueError("digest_time must be in HH:MM 24-hour format")
    hour, minute = int(match.group(1)), int(match.group(2))
    trigger = CronTrigger(hour=hour, minute=minute, timezone=SHANGHAI_TZ)
    existing = scheduler.get_job(DAILY_DIGEST_JOB_ID)
    if existing is not None:
        job = scheduler.reschedule_job(DAILY_DIGEST_JOB_ID, trigger=trigger)
    else:
        job = scheduler.add_job(
            run_daily_digest,
            trigger=trigger,
            id=DAILY_DIGEST_JOB_ID,
            replace_existing=True,
            misfire_grace_time=300,
            coalesce=True,
        )
    next_run = getattr(job, "next_run_time", None)
    return next_run.isoformat() if next_run else None


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global scheduler
    ensure_data_dirs()
    init_db()
    cfg = load_config()
    if not scheduler.running:
        scheduler = BackgroundScheduler(timezone=SHANGHAI_TZ)
        scheduler.start()
    reschedule_daily_digest(cfg["digest_time"])
    try:
        yield
    finally:
        if scheduler.running:
            scheduler.shutdown(wait=False)


app = FastAPI(title="WeChat Group Dehydration Firewall", lifespan=lifespan)


class IngestMessage(BaseModel):
    group_name: str
    sender: str
    msg_type: str = "text"
    content: str = ""
    ts: Union[int, float, str]
    at_me: bool = False
    at_all: bool = False


class ConfigUpdate(BaseModel):
    watched_groups: Optional[Union[list[str], str]] = None
    vip_senders: Optional[Union[list[str], str]] = None
    high_risk_kw: Optional[Union[list[str], str]] = None
    urgent_kw: Optional[Union[list[str], str]] = None
    digest_time: Optional[str] = Field(default=None)
    off_peak_only: Optional[bool] = None
    peak_windows: Optional[Union[list[str], str]] = None
    peak_weekdays_only: Optional[bool] = None
    user_email: Optional[str] = None
    dida_email: Optional[str] = None


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/ingest")
def ingest_messages(
    items: list[IngestMessage],
    _token: str = Depends(verify_token),
) -> dict[str, Any]:
    config = load_config()
    vip_senders = [s.lower() for s in config["vip_senders"] if s.strip()]
    high_risk_kw = [k.strip() for k in config["high_risk_kw"] if k.strip()]
    urgent_kw = [k.strip() for k in config["urgent_kw"] if k.strip()]

    inserted = 0
    duplicates = 0
    evidence_saved = 0
    urgent_alerts_sent = 0
    deferred_urgent_peak = 0
    errors: list[str] = []

    with closing(get_db_connection()) as conn:
        for item in items:
            ts_str = str(item.ts)
            raw_sig = f"{item.group_name}|{item.sender}|{ts_str}|{item.content}"
            msg_hash = hashlib.sha256(raw_sig.encode("utf-8")).hexdigest()

            sender_lower = item.sender.lower()
            content_lower = item.content.lower()

            is_vip = 1 if any(vip in sender_lower for vip in vip_senders) else 0
            is_non_text = (
                1
                if (
                    item.msg_type.strip().lower() in NON_TEXT_TYPES
                    or NON_TEXT_RE.search(item.content) is not None
                )
                else 0
            )
            at_me_int = 1 if item.at_me else 0
            at_all_int = 1 if (item.at_all or "@所有人" in item.content) else 0
            never_drop = 1 if (is_vip or is_non_text or at_me_int) else 0

            matched_high_risk = [kw for kw in high_risk_kw if kw.lower() in content_lower]
            matched_urgent = [kw for kw in urgent_kw if kw.lower() in content_lower]

            with conn:
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO messages (
                        msg_hash, group_name, sender, msg_type, content, ts,
                        at_me, at_all, is_vip, is_non_text, never_drop, processed
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                    """,
                    (
                        msg_hash,
                        item.group_name,
                        item.sender,
                        item.msg_type,
                        item.content,
                        ts_str,
                        at_me_int,
                        at_all_int,
                        is_vip,
                        is_non_text,
                        never_drop,
                    ),
                )

            if cur.rowcount == 0:
                duplicates += 1
                continue

            inserted += 1
            msg_record = {
                "recorded_at": now_shanghai().isoformat(),
                "msg_hash": msg_hash,
                "group_name": item.group_name,
                "sender": item.sender,
                "msg_type": item.msg_type,
                "content": item.content,
                "ts": ts_str,
                "at_me": bool(at_me_int),
                "at_all": bool(at_all_int),
                "is_vip": bool(is_vip),
                "is_non_text": bool(is_non_text),
                "never_drop": bool(never_drop),
                "matched_high_risk_kw": matched_high_risk,
            }

            if is_vip or at_me_int or matched_high_risk:
                _append_evidence(msg_record)
                evidence_saved += 1

            if (at_me_int or is_vip or at_all_int) and matched_urgent:
                try:
                    all_ctx = _fetch_recent_group_context(
                        conn,
                        item.group_name,
                        cur.lastrowid or 0,
                        ts_str,
                        limit=10,
                        max_age_sec=1800,
                    )
                    ctx_stage1 = all_ctx[-3:]
                    can_expand = len(all_ctx) > len(ctx_stage1)
                    verdict = _verify_instant_tier3(
                        msg_record,
                        matched_urgent,
                        context_rows=ctx_stage1,
                        allow_more_context=can_expand,
                    )
                    if can_expand and bool(verdict.get("needs_more_context")):
                        verdict = _verify_instant_tier3(
                            msg_record,
                            matched_urgent,
                            context_rows=all_ctx,
                            allow_more_context=False,
                        )
                    if bool(verdict.get("is_urgent_tier3")):
                        urgent_alerts_sent += _send_instant_urgent_alert(
                            config, msg_record, verdict
                        )
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Instant Tier-3 check/alert failed: %s", exc)
                    errors.append(f"instant_alert_error: {exc}")

    return {
        "status": "ok",
        "received": len(items),
        "inserted": inserted,
        "duplicates": duplicates,
        "evidence_saved": evidence_saved,
        "urgent_alerts_sent": urgent_alerts_sent,
        "deferred_urgent_peak": deferred_urgent_peak,
        "errors": errors,
    }


@app.post("/digest/run")
def trigger_digest(
    force: bool = Query(default=False),
    _token: str = Depends(verify_token),
) -> dict[str, Any]:
    return run_daily_digest(force=force)


@app.get("/api/groups")
def get_watched_groups(_token: str = Depends(verify_token)) -> dict[str, Any]:
    cfg = load_config()
    return {"watched_groups": cfg["watched_groups"]}


@app.post("/api/config")
def update_config(
    payload: ConfigUpdate,
    _token: str = Depends(verify_token),
) -> dict[str, Any]:
    current = load_config()
    incoming = payload.model_dump(exclude_none=True)
    merged = {**current, **incoming}
    try:
        saved = save_config(merged)
        next_run = reschedule_daily_digest(saved["digest_time"])
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {
        "status": "ok",
        "config": saved,
        "next_run_time": next_run,
        "is_off_peak_now": is_off_peak_time(saved),
    }


def _safe_json_for_script(obj: Any) -> str:
    return (
        json.dumps(obj, ensure_ascii=False)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )


@app.get("/admin", response_class=HTMLResponse)
def admin_page(token: Optional[str] = Query(default=None)) -> HTMLResponse:
    _check_token(token)
    cfg = load_config()
    llm_cfg = resolve_llm_settings()
    off_peak_now = is_off_peak_time(cfg)
    watched_text = "\n".join(cfg["watched_groups"])
    vip_text = "\n".join(cfg["vip_senders"])
    high_risk_text = "\n".join(cfg["high_risk_kw"])
    urgent_text = "\n".join(cfg["urgent_kw"])
    peak_windows_text = ", ".join(cfg["peak_windows"])
    off_peak_checked = "checked" if cfg["off_peak_only"] else ""
    weekdays_checked = "checked" if cfg["peak_weekdays_only"] else ""
    window_badge = (
        "<span class='badge badge-ok'>当前：低价优惠时段</span>"
        if off_peak_now
        else "<span class='badge badge-warn'>当前：高峰时段 · 已拦截模型调用</span>"
    )
    token_js = _safe_json_for_script(token or "")

    html_page = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>微信群情绪脱水防火墙 · 热配置</title>
  <style>
    :root {{ --bg:#f3f4f6; --card:#ffffff; --text:#111827; --muted:#6b7280; --primary:#2563eb; --danger:#dc2626; --border:#d1d5db; }}
    * {{ box-sizing:border-box; }}
    body {{ margin:0; padding:16px; background:var(--bg); color:var(--text); font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif; }}
    .wrap {{ max-width:640px; margin:0 auto; background:var(--card); border-radius:12px; padding:20px; box-shadow:0 2px 10px rgba(0,0,0,.06); }}
    h1 {{ font-size:20px; margin:0 0 6px; }}
    .sub {{ font-size:13px; color:var(--muted); margin:0 0 10px; }}
    .badges {{ display:flex; gap:8px; flex-wrap:wrap; margin-bottom:14px; }}
    .badge {{ display:inline-block; padding:4px 8px; border-radius:6px; font-size:12px; font-weight:600; }}
    .badge-info {{ background:#eff6ff; color:#1d4ed8; }}
    .badge-ok {{ background:#ecfdf5; color:#065f46; }}
    .badge-warn {{ background:#fef3c7; color:#92400e; }}
    label {{ display:block; font-size:14px; font-weight:600; margin:14px 0 6px; }}
    .check-row {{ display:flex; align-items:center; gap:8px; margin-top:12px; font-size:14px; font-weight:600; }}
    .check-row input[type="checkbox"] {{ width:auto; margin:0; }}
    textarea, input[type="text"], input[type="email"] {{ width:100%; padding:10px 12px; border:1px solid var(--border); border-radius:8px; font-size:14px; font-family:inherit; }}
    textarea {{ min-height:76px; resize:vertical; }}
    .hint {{ font-size:12px; color:var(--muted); margin-top:4px; }}
    .actions {{ display:flex; gap:10px; margin-top:20px; flex-wrap:wrap; }}
    button {{ flex:1 1 160px; padding:12px 16px; border:none; border-radius:8px; font-size:15px; font-weight:600; cursor:pointer; color:#fff; }}
    .btn-save {{ background:var(--primary); }}
    .btn-digest {{ background:#059669; }}
    button:disabled {{ opacity:.6; cursor:not-allowed; }}
    #status {{ margin-top:16px; padding:12px; border-radius:8px; font-size:13px; white-space:pre-wrap; word-break:break-word; display:none; }}
    .ok {{ background:#ecfdf5; color:#065f46; border:1px solid #a7f3d0; }}
    .err {{ background:#fef2f2; color:#991b1b; border:1px solid #fecaca; }}
  </style>
</head>
<body>
  <div class="wrap">
    <h1>微信群情绪脱水防火墙</h1>
    <p class="sub">只读 MVP · 实时热配置面板（换行或逗号分隔列表项）</p>
    <div class="badges">
      <span class="badge badge-info">模型：{html.escape(llm_cfg['provider'])} / {html.escape(llm_cfg['model'])}</span>
      {window_badge}
    </div>

    <label for="watched_groups">监控群名（watched_groups）</label>
    <textarea id="watched_groups">{html.escape(watched_text)}</textarea>

    <label for="vip_senders">关键人白名单（vip_senders）</label>
    <textarea id="vip_senders">{html.escape(vip_text)}</textarea>

    <label for="high_risk_kw">高风险留证关键词（high_risk_kw）</label>
    <textarea id="high_risk_kw">{html.escape(high_risk_text)}</textarea>

    <label for="urgent_kw">即时告警关键词（urgent_kw）</label>
    <textarea id="urgent_kw">{html.escape(urgent_text)}</textarea>

    <label for="digest_time">每日汇总时间（Asia/Shanghai, HH:MM）</label>
    <input id="digest_time" type="text" value="{html.escape(cfg['digest_time'])}" placeholder="22:00">

    <label class="check-row">
      <input id="off_peak_only" type="checkbox" {off_peak_checked}>
      仅在低价优惠时段调用大模型（高峰时段自动延后至日报）
    </label>
    <label class="check-row">
      <input id="peak_weekdays_only" type="checkbox" {weekdays_checked}>
      周末全天按低价时段处理（仅周一至周五避开高峰）
    </label>

    <label for="peak_windows">高峰避让时段（peak_windows，北京时间 HH:MM-HH:MM）</label>
    <input id="peak_windows" type="text" value="{html.escape(peak_windows_text)}" placeholder="09:00-12:00, 14:00-18:00">

    <label for="user_email">日报接收邮箱（user_email）</label>
    <input id="user_email" type="email" value="{html.escape(cfg['user_email'])}" placeholder="you@example.com">

    <label for="dida_email">滴答清单专属收件箱（dida_email）</label>
    <input id="dida_email" type="email" value="{html.escape(cfg['dida_email'])}" placeholder="todo+xxx@mail.dida365.com">

    <div class="actions">
      <button class="btn-save" id="btnSave" type="button" onclick="saveConfig()">保存并生效</button>
      <button class="btn-digest" id="btnDigest" type="button" onclick="runDigest()">立即测试汇总</button>
    </div>

    <div id="status"></div>
  </div>

  <script>
    const TOKEN = {token_js};
    function showStatus(ok, text) {{
      const el = document.getElementById("status");
      el.className = ok ? "ok" : "err";
      el.textContent = text;
      el.style.display = "block";
    }}
    function setBusy(busy) {{
      document.getElementById("btnSave").disabled = busy;
      document.getElementById("btnDigest").disabled = busy;
    }}
    async function saveConfig() {{
      setBusy(true);
      try {{
        const payload = {{
          watched_groups: document.getElementById("watched_groups").value,
          vip_senders: document.getElementById("vip_senders").value,
          high_risk_kw: document.getElementById("high_risk_kw").value,
          urgent_kw: document.getElementById("urgent_kw").value,
          digest_time: document.getElementById("digest_time").value.trim(),
          off_peak_only: document.getElementById("off_peak_only").checked,
          peak_weekdays_only: document.getElementById("peak_weekdays_only").checked,
          peak_windows: document.getElementById("peak_windows").value,
          user_email: document.getElementById("user_email").value.trim(),
          dida_email: document.getElementById("dida_email").value.trim()
        }};
        const res = await fetch("/api/config", {{
          method: "POST",
          headers: {{ "Content-Type": "application/json", "x-token": TOKEN }},
          body: JSON.stringify(payload)
        }});
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || JSON.stringify(data));
        showStatus(true, "保存成功！下次汇总时间：" + (data.next_run_time || payload.digest_time));
      }} catch (err) {{
        showStatus(false, "保存失败：" + err.message);
      }} finally {{
        setBusy(false);
      }}
    }}
    async function runDigest() {{
      setBusy(true);
      try {{
        const res = await fetch("/digest/run", {{
          method: "POST",
          headers: {{ "x-token": TOKEN }}
        }});
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || JSON.stringify(data));
        showStatus(true, "汇总执行完成：\\n" + JSON.stringify(data, null, 2));
      }} catch (err) {{
        showStatus(false, "汇总失败：" + err.message);
      }} finally {{
        setBusy(false);
      }}
    }}
  </script>
</body>
</html>"""
    return HTMLResponse(content=html_page)
