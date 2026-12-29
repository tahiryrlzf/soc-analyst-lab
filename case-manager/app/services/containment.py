import json
import sqlite3
import urllib.error
import urllib.request

from app.config import AGENT_TOKEN, AGENT_URL
from app.constants import UNKNOWN_AGENT
from app.database import get_db, log_event
from app.utils.common import now_utc


def call_agent(path, payload):
    if not AGENT_TOKEN:
        return {"ok": False, "error": "BLOCK_AGENT_TOKEN non configuré"}
    req = urllib.request.Request(
        AGENT_URL + path,
        data=json.dumps(payload).encode(),
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer " + AGENT_TOKEN,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        try:
            return json.loads(e.read())
        except Exception:
            return {"ok": False, "error": f"HTTP {e.code}"}
    except Exception as e:
        return {"ok": False, "error": str(e)[:200]}


def apply_containment(incident_id, ip, action):
    """action = 'block' ou 'unblock'."""
    res = call_agent("/" + action, {"ip": ip})
    conn = get_db()
    ts = now_utc()
    label = "Blocage" if action == "block" else "Déblocage"
    results = res.get("results")
    if not results:
        log_event(
            conn,
            incident_id,
            "Analyste SOC",
            f"Pare-feu : {label} impossible",
            res.get("error", "réponse invalide de l'agent"),
        )
    else:
        for srv, r in results.items():
            ok = bool(r.get("ok"))
            if ok:
                conn.execute(
                    "INSERT INTO containment_events (ip, tool, server, action, details, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (ip, "nftables", srv, action, r.get("msg", "")[:255], ts),
                )
            log_event(
                conn,
                incident_id,
                "Analyste SOC",
                f"Pare-feu {label.lower()} : {srv} {'OK' if ok else 'ÉCHEC'}",
                f"IP {ip} | {r.get('msg', '')}",
            )
    conn.commit()
    conn.close()
    return res


def normalize_manual_status(status: str) -> str:
    """Nettoie un statut manuel : retire les anciennes valeurs Fail2ban
    qui ne doivent plus être stockées (Fail2ban est affiché à part)."""
    if not status:
        return "Aucun"
    s = str(status).strip()
    low = s.lower()
    if "fail2ban" in low or low.startswith("confié") or low.startswith("confie"):
        return "Aucun"
    return s


def _empty_fail2ban_info() -> dict:
    return {
        "blocked": False,
        "servers": [],
        "tools": [],
        "is_fail2ban": False,
        "status_label": "",
        "released": False,
        "has_events": False,
    }


def _build_fail2ban_info_from_rows(rows) -> dict:
    if not rows:
        return _empty_fail2ban_info()

    latest_by_server = {}
    for r in rows:
        server = r["server"] or "Inconnu"
        if server not in latest_by_server:
            latest_by_server[server] = (r["tool"], r["action"])

    banned = []
    tools = set()
    has_fail2ban = False
    for server, (tool, action) in latest_by_server.items():
        act = (action or "").lower()
        if not any(x in act for x in ["unban", "release", "allow", "unblock"]):
            banned.append(server)
            raw_tool = (tool or "Inconnu").strip()
            if "fail2ban" in raw_tool.lower():
                has_fail2ban = True
                tools.add("Fail2ban")
            elif "nftables" in raw_tool.lower():
                tools.add("nftables")
            else:
                tools.add(raw_tool)

    status_label = "Blocage auto" if has_fail2ban else "Statut manuel"

    return {
        "blocked": len(banned) > 0,
        "servers": sorted(banned),
        "tools": sorted(tools),
        "is_fail2ban": has_fail2ban,
        "status_label": status_label,
        "released": len(banned) == 0 and len(latest_by_server) > 0,
        "has_events": True,
    }


def _fetch_containment_rows_by_ips(conn, ips: list) -> dict:
    """Charge en une seule requête SQLite tous les événements de confinement
    pour une liste d'IPs dédupliquées (triés par id DESC)."""
    unique_ips = sorted({ip for ip in ips if ip and ip != "Unknown"})
    if not unique_ips:
        return {}

    by_ip = {ip: [] for ip in unique_ips}
    chunk_size = 500
    for start in range(0, len(unique_ips), chunk_size):
        chunk = unique_ips[start:start + chunk_size]
        placeholders = ",".join("?" * len(chunk))
        rows = conn.execute(
            f"SELECT ip, tool, server, action FROM containment_events WHERE ip IN ({placeholders}) ORDER BY id DESC",
            chunk,
        ).fetchall()
        for r in rows:
            by_ip[r["ip"]].append(r)
    return by_ip


def get_fail2ban_info(conn, ip: str) -> dict:
    """Retourne l'état de blocage (Fail2ban auto ou nftables via Case Manager)
    pour une IP donnée, agrégé par serveur."""
    if not ip or ip == "Unknown":
        return _empty_fail2ban_info()

    rows = conn.execute(
        "SELECT tool, server, action FROM containment_events WHERE ip=? ORDER BY id DESC",
        (ip,),
    ).fetchall()

    return _build_fail2ban_info_from_rows(rows)


def get_fail2ban_state_map(conn, incidents) -> dict:
    ips = [
        (inc["ip"] if isinstance(inc, sqlite3.Row) else inc.get("ip"))
        for inc in incidents
    ]
    by_ip = _fetch_containment_rows_by_ips(conn, ips)
    result = {}
    for ip in ips:
        if not ip or ip in result:
            continue
        if ip == "Unknown":
            result[ip] = _empty_fail2ban_info()
        else:
            result[ip] = _build_fail2ban_info_from_rows(by_ip.get(ip, []))
    return result


def get_affected_agents(conn, ip: str, primary_agent: str) -> list:
    """Retourne la liste triée des agents/serveurs concernés pour l'IP d'un ticket,
    en combinant l'agent initial du ticket et les serveurs vus dans containment_events."""
    agents = set()
    base = (primary_agent or "").strip()
    if base and base.lower() not in {"inconnu", "unknown", "-"}:
        agents.add(base)

    if ip and ip != "Unknown":
        rows = conn.execute(
            "SELECT DISTINCT server FROM containment_events WHERE ip=? AND server != ''",
            (ip,),
        ).fetchall()
        for r in rows:
            srv = (r["server"] or "").strip()
            if srv and srv.lower() not in {"inconnu", "unknown", "-"}:
                agents.add(srv)

    if agents:
        return sorted(agents)
    return [base or UNKNOWN_AGENT]


def get_affected_agents_map(conn, incidents) -> dict:
    ips = [
        (inc["ip"] if isinstance(inc, sqlite3.Row) else inc.get("ip"))
        for inc in incidents
    ]
    by_ip = _fetch_containment_rows_by_ips(conn, ips)

    result = {}
    for inc in incidents:
        inc_id = inc["id"] if isinstance(inc, sqlite3.Row) else inc.get("id")
        ip = inc["ip"] if isinstance(inc, sqlite3.Row) else inc.get("ip")
        agent = inc["agent_name"] if isinstance(inc, sqlite3.Row) else inc.get("agent_name")

        agents = set()
        base = (agent or "").strip()
        if base and base.lower() not in {"inconnu", "unknown", "-"}:
            agents.add(base)

        if ip and ip != "Unknown":
            for r in by_ip.get(ip, []):
                srv = (r["server"] or "").strip()
                if srv and srv.lower() not in {"inconnu", "unknown", "-"}:
                    agents.add(srv)

        result[inc_id] = sorted(agents) if agents else [base or UNKNOWN_AGENT]
    return result
