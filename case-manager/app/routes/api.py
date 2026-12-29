import ipaddress
from datetime import datetime, timedelta, timezone
from flask import Blueprint, jsonify, request

from app.constants import SEV_ORDER, UNKNOWN_AGENT
from app.database import get_db, insert_log, log_event, upsert_summary_event
from app.services.allowlist import is_allowlisted
from app.services.containment import get_fail2ban_info
from app.services.parsing import parse_log
from app.services.severity import merge_wazuh_and_script_severity, wazuh_base_severity
from app.utils.common import (
    clean_shuffle_val,
    extract_ip,
    is_loopback_ip,
    now_utc,
    parse_optional_int,
    parse_tristate,
    to_int,
)

api_bp = Blueprint("api", __name__)


@api_bp.route("/containment/event", methods=["POST"])
def containment_event():
    """Reçoit un événement de confinement (Fail2ban, EDR, firewall, etc.)
    depuis Shuffle. Stocke l'événement dans containment_events.
    N'écrase PAS le statut manuel de confinement."""
    data = request.get_json(force=True, silent=True) or {}
    ip_text = clean_shuffle_val(data.get("ip", ""))

    try:
        ip_val = str(ipaddress.ip_address(ip_text))
    except ValueError:
        return jsonify({"success": False, "error": "invalid ip"}), 400

    tool = clean_shuffle_val(data.get("tool", "Outil Inconnu"))[:50] or "Outil Inconnu"
    action = clean_shuffle_val(data.get("action", "")).lower()
    server = clean_shuffle_val(data.get("server") or "inconnu")[:100]
    details = clean_shuffle_val(data.get("details", ""))[:255]

    if not action:
        return jsonify({"success": False, "error": "action is required"}), 400

    conn = get_db()
    ts = now_utc()

    conn.execute(
        "INSERT INTO containment_events (ip, tool, server, action, details, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (ip_val, tool, server, action, details, ts),
    )

    ticket = conn.execute(
        "SELECT * FROM incidents WHERE ip=? ORDER BY (status='open') DESC, id DESC LIMIT 1",
        (ip_val,),
    ).fetchone()

    ticket_id = None
    if ticket:
        ticket_id = ticket["id"]
        conn.execute(
            "UPDATE incidents SET last_seen = CASE WHEN ? > COALESCE(last_seen, '') THEN ? ELSE last_seen END WHERE id=?",
            (ts, ts, ticket_id),
        )
        log_event(
            conn,
            ticket_id,
            tool,
            f"Action de réponse : {action.upper()}",
            f"Serveur: {server} | Détails: {details or 'Aucun'}",
        )

    conn.commit()
    conn.close()
    return jsonify({"success": True, "stored": True, "ticket_id": ticket_id}), 200


@api_bp.route("/incidents", methods=["POST"])
def create_incident():
    data = request.get_json(force=True, silent=True)
    if not isinstance(data, dict) or not data:
        return jsonify({"success": False, "error": "invalid or empty JSON body"}), 400

    nested = data.get("data")
    raw_text = clean_shuffle_val(data.get("raw_text") or data.get("text") or "")

    ip_val = (
        extract_ip(data.get("ip", ""))
        or extract_ip(data.get("src_ip", ""))
        or (extract_ip(nested.get("srcip", "")) if isinstance(nested, dict) else "")
        or extract_ip(raw_text)
        or "Unknown"
    )

    rule_val = clean_shuffle_val(data.get("rule_description", ""))
    rule_id = clean_shuffle_val(data.get("rule_id", ""))
    rule_level = to_int(clean_shuffle_val(data.get("rule_level", 0)))

    agent_name = clean_shuffle_val(data.get("agent_name", ""))
    if not agent_name or agent_name == "-" or agent_name.startswith("$"):
        agent_name = UNKNOWN_AGENT

    evidence = parse_log(raw_text)
    targeted_user = str(data.get("targeted_user") or "").strip() or evidence["user"]
    ssh_port = evidence["port"]
    failure_type = evidence["failure"]

    score_raw = parse_optional_int(clean_shuffle_val(data.get("abuse_score")))
    abuse_checked = score_raw is not None
    abuse_score = max(0, min(100, score_raw)) if abuse_checked else 0
    abuse_reports = max(0, parse_optional_int(clean_shuffle_val(data.get("abuse_reports"))) or 0)

    # Secours AlienVault OTX : n'est utilisé que si AbuseIPDB n'a pas donné de score
    otx_raw = parse_optional_int(clean_shuffle_val(data.get("otx_pulses")))
    otx_pulses = max(0, otx_raw) if (otx_raw is not None and not abuse_checked) else -1

    no_reputation = ip_val == "Unknown" or is_loopback_ip(ip_val)
    if no_reputation:
        abuse_checked, abuse_score, abuse_reports, otx_pulses = False, 0, 0, -1

    if abuse_checked:
        rep_source = "AbuseIPDB"
    elif otx_pulses >= 0:
        rep_source = "AlienVault OTX"
    else:
        rep_source = ""

    explicit_success = parse_tristate(clean_shuffle_val(data.get("login_success")))
    if evidence["success"] or explicit_success is True:
        login_success = 1
    elif explicit_success is False:
        login_success = 0
    else:
        login_success = -1

    tlp = clean_shuffle_val(data.get("tlp", "AMBER")).upper()
    if tlp not in {"WHITE", "GREEN", "AMBER", "RED"}:
        tlp = "AMBER"
    pap = clean_shuffle_val(data.get("pap", "AMBER")).upper()
    if pap not in {"WHITE", "GREEN", "AMBER", "RED"}:
        pap = "AMBER"

    conn = get_db()
    ts = now_utc()
    allowlisted = is_allowlisted(conn, ip_val)

    one_hour_ago = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S UTC")

    if ip_val == "Unknown":
        existing = conn.execute(
            """
            SELECT * FROM incidents
            WHERE ip = 'Unknown' AND rule_id = ? AND agent_name = ? AND rule_description = ? AND status = 'open'
              AND COALESCE(NULLIF(last_seen, ''), created_at) >= ?
            ORDER BY id DESC LIMIT 1
            """,
            (rule_id, agent_name, rule_val, one_hour_ago),
        ).fetchone()
    else:
        existing = conn.execute(
            """
            SELECT * FROM incidents
            WHERE ip = ? AND rule_description = ? AND status = 'open'
              AND COALESCE(NULLIF(last_seen, ''), created_at) >= ?
            ORDER BY id DESC LIMIT 1
            """,
            (ip_val, rule_val, one_hour_ago),
        ).fetchone()

    if existing:
        inc_id = existing["id"]
        new_occ = (existing["occurrences"] or 1) + 1

        cur_checked = 1 if existing["abuse_checked"] is None else existing["abuse_checked"]
        cur_score = existing["abuse_score"] or 0
        cur_reports = existing["abuse_reports"] or 0
        if abuse_checked:
            cur_checked, cur_score, cur_reports = 1, abuse_score, abuse_reports
        if no_reputation:
            cur_checked, cur_score, cur_reports = 0, 0, 0

        cur_otx = -1 if existing["otx_pulses"] is None else existing["otx_pulses"]
        cur_src = existing["rep_source"] or ""
        if no_reputation:
            cur_otx, cur_src = -1, ""
        elif abuse_checked:
            cur_src = "AbuseIPDB"
        elif otx_pulses >= 0 and not cur_checked:
            cur_otx, cur_src = otx_pulses, "AlienVault OTX"

        # Complète le pays / FAI s'ils manquaient à la création (quota atteint à ce moment-là)
        cur_country = existing["country"] or clean_shuffle_val(data.get("country", ""))
        cur_isp = existing["isp"] or clean_shuffle_val(data.get("isp", ""))

        cur_login = -1 if existing["login_success"] is None else existing["login_success"]
        if login_success == 1:
            cur_login = 1
        elif login_success == 0 and cur_login == -1:
            cur_login = 0

        cur_user = existing["targeted_user"] or targeted_user
        cur_port = existing["ssh_port"] or ssh_port
        cur_failure = existing["failure_type"] or failure_type

        old_sev = existing["severity"] or "medium"
        new_sev, new_reason = old_sev, existing["severity_reason"] or ""
        sev_changed = False

        if not existing["severity_locked"]:
            if no_reputation:
                computed = wazuh_base_severity(rule_level)
                if SEV_ORDER[computed] > SEV_ORDER.get(old_sev, 1):
                    new_sev = computed
                    new_reason = f"Alerte système répétée (Niveau Wazuh {rule_level})."
                    sev_changed = True
            else:
                computed, reason = merge_wazuh_and_script_severity(
                    rule_level=rule_level,
                    allowlisted=allowlisted,
                    abuse_checked=bool(cur_checked),
                    abuse_score=cur_score,
                    otx_pulses=cur_otx,
                    occurrences=new_occ,
                    targeted_user=cur_user,
                    login_success=cur_login,
                )
                if SEV_ORDER[computed] > SEV_ORDER.get(old_sev, 1):
                    new_sev, new_reason, sev_changed = computed, reason, True

        conn.execute(
            """
            UPDATE incidents
            SET occurrences=?, last_seen=?, abuse_checked=?, abuse_score=?, abuse_reports=?,
                otx_pulses=?, rep_source=?, country=?, isp=?,
                login_success=?, targeted_user=?, ssh_port=?, failure_type=?,
                severity=?, severity_reason=?
            WHERE id=?
            """,
            (new_occ, ts, cur_checked, cur_score, cur_reports,
             cur_otx, cur_src, cur_country, cur_isp,
             cur_login, cur_user, cur_port,
             cur_failure, new_sev, new_reason, inc_id),
        )
        insert_log(conn, inc_id, ts, raw_text, targeted_user, ssh_port, failure_type)
        upsert_summary_event(conn, inc_id, new_occ, existing["created_at"], ts, ip_val)

        if sev_changed:
            log_event(
                conn, inc_id, "Shuffle SOAR", "Sévérité relevée automatiquement",
                f"{old_sev.upper()} → {new_sev.upper()} : {new_reason}",
            )
        if cur_login == 1 and (existing["login_success"] or -1) != 1:
            log_event(
                conn, inc_id, "Shuffle SOAR", "ALERTE : Connexion réussie détectée",
                f"Une connexion réussie depuis {ip_val} a été observée sur un ticket existant.",
            )
        conn.commit()
        conn.close()
        return jsonify({"success": True, "id": inc_id, "message": "Deduplicated", "severity": new_sev}), 200

    if no_reputation:
        severity = wazuh_base_severity(rule_level)
        if rule_level <= 4:
            severity = "low"
        severity_reason = f"Alerte système basée sur le niveau Wazuh : {rule_level}."
    else:
        severity, severity_reason = merge_wazuh_and_script_severity(
            rule_level=rule_level,
            allowlisted=allowlisted,
            abuse_checked=abuse_checked,
            abuse_score=abuse_score,
            otx_pulses=otx_pulses,
            occurrences=1,
            targeted_user=targeted_user,
            login_success=login_success,
        )

    initial_manual_status = "Aucun"

    c_history = []
    if ip_val != "Unknown":
        c_history = conn.execute(
            "SELECT * FROM containment_events WHERE ip=? ORDER BY id DESC LIMIT 10", (ip_val,)
        ).fetchall()

    conn.execute(
        """
        INSERT INTO incidents (
            created_at, last_seen, ip, country, isp, rule_description,
            rule_id, rule_level, agent_name,
            severity, severity_reason, tlp, pap, assignee, raw_text, analyst_notes,
            targeted_user, ssh_port, failure_type, login_success,
            abuse_checked, abuse_score, abuse_reports, otx_pulses, rep_source, status, occurrences, containment_status
        ) VALUES (
            ?, ?, ?, ?, ?, ?,
            ?, ?, ?,
            ?, ?, ?, ?, ?, ?, ?,
            ?, ?, ?, ?,
            ?, ?, ?, ?, ?, 'open', 1, ?
        )
        """,
        (
            ts,
            ts,
            ip_val,
            clean_shuffle_val(data.get("country", "")),
            clean_shuffle_val(data.get("isp", "")),
            rule_val,
            rule_id,
            rule_level,
            agent_name,
            severity,
            severity_reason,
            tlp,
            pap,
            clean_shuffle_val(data.get("assignee", "Analyste SOC N1")),
            raw_text,
            clean_shuffle_val(data.get("analyst_notes", "")),
            targeted_user,
            ssh_port,
            failure_type,
            login_success,
            1 if abuse_checked else 0,
            abuse_score,
            abuse_reports,
            otx_pulses,
            rep_source,
            initial_manual_status,
        ),
    )
    new_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]

    if ip_val == "Unknown":
        default_tasks = [
            "Identifier l'hôte et le processus / fichier concerné",
            "Vérifier si le changement est attendu (maintenance, mise à jour)",
            "Déterminer le verdict (Vrai positif / Faux positif)",
        ]
    else:
        default_tasks = [
            "Vérifier la réputation de l'IP observable",
            "Corréler les événements dans Wazuh / logs système",
            "Déterminer le verdict (Vrai positif / Faux positif)",
        ]
    for task in default_tasks:
        conn.execute(
            "INSERT INTO incident_tasks (incident_id, title, done, created_at) VALUES (?, ?, 0, ?)",
            (new_id, task, ts),
        )

    insert_log(conn, new_id, ts, raw_text, targeted_user, ssh_port, failure_type)

    if abuse_checked:
        rep_txt = f"AbuseIPDB {abuse_score}% ({abuse_reports} signalements)"
    elif otx_pulses >= 0:
        rep_txt = f"OTX : {otx_pulses} pulse(s)"
    else:
        rep_txt = "non vérifié"
    log_event(
        conn, new_id, "Shuffle SOAR", "Ticket créé automatiquement",
        f"Règle : {rule_val} (ID {rule_id}) | IP : {ip_val} | Réputation : {rep_txt}",
    )
    log_event(
        conn, new_id, "Shuffle SOAR", f"Sévérité calculée : {severity.upper()}", severity_reason,
    )
    if c_history:
        lines = []
        for e in reversed(c_history):
            lines.append(f"{e['created_at']} : {e['tool']} ({e['action']}) sur {e['server']}")
        f2b = get_fail2ban_info(conn, ip_val)
        status_txt = "IP bloquée" if f2b["blocked"] else "libérée"
        log_event(
            conn, new_id, "Containment", "Historique des actions à la création",
            " | ".join(lines) + f" → État : {status_txt}.",
        )
    conn.commit()
    conn.close()
    return jsonify({"success": True, "id": new_id, "severity": severity}), 201


@api_bp.route("/incidents", methods=["GET"])
def list_incidents():
    conn = get_db()
    rows = conn.execute("SELECT * FROM incidents ORDER BY id DESC").fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])
