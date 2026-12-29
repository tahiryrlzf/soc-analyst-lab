import ipaddress
import re
from datetime import datetime, timezone
from flask import request

from app.constants import IPV4_RE, SHUFFLE_VAR_RE


def extract_ip(value) -> str:
    text = clean_shuffle_val(value)
    candidates = [text] + IPV4_RE.findall(text)
    for cand in candidates:
        try:
            addr = ipaddress.ip_address(cand.strip())
        except ValueError:
            continue
        if not addr.is_unspecified:
            return str(addr)
    return ""


def is_loopback_ip(ip_text) -> bool:
    """True pour 127.0.0.0/8 et ::1 : pas de réputation AbuseIPDB applicable."""
    try:
        return ipaddress.ip_address(str(ip_text).strip()).is_loopback
    except ValueError:
        return False


def clean_shuffle_val(value) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    if text.startswith("{{") and text.endswith("}}") and len(text) > 4:
        text = text[2:-2].strip()
    text = SHUFFLE_VAR_RE.sub("", text)
    return re.sub(r"[ \t]{2,}", " ", text).strip()


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def parse_optional_int(value):
    if value is None:
        return None
    try:
        text = str(value).strip()
        if not text:
            return None
        return int(float(text))
    except (ValueError, TypeError, OverflowError):
        return None


def parse_tristate(value):
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower() if value is not None else ""
    if text in {"1", "true", "yes", "oui"}:
        return True
    if text in {"0", "false", "no", "non"}:
        return False
    return None


def to_int(value, default: int = 0) -> int:
    try:
        return int(float(str(value).strip()))
    except (ValueError, TypeError):
        return default


def csv_safe(value):
    if value is None:
        return ""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def wants_html() -> bool:
    if request.form:
        return True
    best = request.accept_mimetypes.best_match(["application/json", "text/html"])
    return best == "text/html" and (
        request.accept_mimetypes["text/html"] > request.accept_mimetypes["application/json"]
    )
