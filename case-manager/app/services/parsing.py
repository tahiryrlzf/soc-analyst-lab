import json
import re
from app.constants import FAILURE_TYPES, PORT_RE, SUCCESS_RE, USER_PATTERNS


def _extract_suricata_dest_port(raw: str) -> str:
    idx = raw.find("full_log=")
    blob = raw[idx + len("full_log="):].strip() if idx != -1 else raw.strip()
    if not blob.startswith("{"):
        m = re.search(r"\{.*\}", blob)
        if not m:
            return ""
        blob = m.group(0)
    try:
        data = json.loads(blob)
    except Exception:
        return ""
    if not isinstance(data, dict):
        return ""
    if data.get("event_type") == "alert":
        dest_port = data.get("dest_port")
        if dest_port is not None and str(dest_port).strip():
            return str(dest_port).strip()
    return ""


def parse_log(raw: str) -> dict:
    info = {"user": "", "port": "", "failure": "", "success": False}
    if not raw:
        return info
    for pattern in USER_PATTERNS:
        match = pattern.search(raw)
        if match:
            info["user"] = match.group(1).strip(" ;,:'\"")
            break
    port = PORT_RE.search(raw)
    if port:
        info["port"] = port.group(1)
    else:
        info["port"] = _extract_suricata_dest_port(raw)
    if SUCCESS_RE.search(raw):
        info["success"] = True
        info["failure"] = "Connexion réussie"
    else:
        for pattern, label in FAILURE_TYPES:
            if pattern.search(raw):
                info["failure"] = label
                break
    return info
