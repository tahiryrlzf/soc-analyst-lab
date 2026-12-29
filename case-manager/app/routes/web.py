import csv
import io
import ipaddress
import json
import math
from collections import Counter
from flask import Blueprint, Response, jsonify, redirect, render_template, request, url_for

from app.constants import CONTAINMENT_STATUSES, PERMANENT_STATUS
from app.database import get_counts, get_db, log_event
from app.services.allowlist import add_to_allowlist, is_allowlisted
from app.services.containment import (
    apply_containment,
    get_affected_agents,
    get_affected_agents_map,
    get_fail2ban_info,
    get_fail2ban_state_map,
    normalize_manual_status,
)
from app.services.metrics import calculate_mttr
from app.utils.common import csv_safe, now_utc, to_int, wants_html

web_bp = Blueprint("web", __name__)

PER_PAGE = 50


@web_bp.route("/incidents/<int:incident_id>/close", methods=["POST"])
def close_incident(incident_id: int):
    data = request.form if request.form else (request.get_json(silent=True) or {})
    res_status = str(data.get("resolution_status", "Vrai positif")).strip() or "Vrai positif"
    res_summary = str(data.get("resolution_summary", "")).strip()
    next_view = str(data.get("next", "dashboard"))
    add_allow = str(data.get("add_allowlist", "")).lower() in {"1", "on", "true", "yes"}

    conn = get_db()
    inc = conn.execute("SELECT ip FROM incidents WHERE id=?", (incident_id,)).fetchone()
    conn.execute(
        """
        UPDATE incidents
        SET status='closed',
            closed_at=?,
            resolution_status=?,
            resolution_summary=?
        WHERE id=?
        """,
        (now_utc(), res_status, res_summary, incident_id),
    )
    log_event(
        conn,
        incident_id,
        "Analyste SOC",
        f"Ticket clôturé ({res_status})",
        res_summary or "Clôture validée depuis la console.",
    )
    if add_allow and inc and inc["ip"]:
        result = add_to_allowlist(conn, inc["ip"], res_summary or res_status, "Analyste SOC")
        if result is None:
            log_event(conn, incident_id, "Analyste SOC", "Allowlist : ajout impossible",
                      f"« {inc['ip']} » n'est pas une adresse IP valide.")
        elif result[1]:
            log_event(conn, incident_id, "Analyste SOC", "IP ajoutée à l'allowlist",
                      f"{result[0]} : les prochaines alertes seront créées en LOW (IP de confiance).")
        else:
            log_event(conn, incident_id, "Analyste SOC", "Allowlist",
                      f"{result[0]} figurait déjà dans l'allowlist.")
    conn.commit()
    conn.close()

    if wants_html():
        if next_view == "detail":
            return redirect(url_for("web.incident_detail", incident_id=incident_id, msg="closed"))
        return redirect(url_for("web.dashboard", msg="closed", case_id=incident_id))
    return jsonify({"success": True, "status": "closed", "resolution_status": res_status})


@web_bp.route("/incidents/<int:incident_id>/reopen", methods=["POST"])
def reopen_incident(incident_id: int):
    next_view = request.form.get("next", "dashboard")
    conn = get_db()
    conn.execute(
        """
        UPDATE incidents
        SET status='open',
            closed_at='',
            resolution_status='',
            resolution_summary=''
        WHERE id=?
        """,
        (incident_id,),
    )
    log_event(conn, incident_id, "Analyste SOC", "Ticket réouvert", "Remis en file active.")
    conn.commit()
    conn.close()

    if wants_html():
        if next_view == "detail":
            return redirect(url_for("web.incident_detail", incident_id=incident_id, msg="reopened"))
        return redirect(url_for("web.dashboard", msg="reopened", case_id=incident_id))
    return jsonify({"success": True, "status": "open"})


@web_bp.route("/incidents/<int:incident_id>/update", methods=["POST"])
def update_incident(incident_id: int):
    severity = request.form.get("severity", "medium").lower()
    if severity not in {"low", "medium", "high", "critical"}:
        severity = "medium"
    tlp = request.form.get("tlp", "AMBER").upper()
    if tlp not in {"WHITE", "GREEN", "AMBER", "RED"}:
        tlp = "AMBER"
    pap = request.form.get("pap", "AMBER").upper()
    if pap not in {"WHITE", "GREEN", "AMBER", "RED"}:
        pap = "AMBER"
    assignee = request.form.get("assignee", "Analyste SOC N1").strip()

    containment_status = request.form.get("containment_status", "Aucun").strip()
    if containment_status not in CONTAINMENT_STATUSES:
        containment_status = "Aucun"

    notes = request.form.get("analyst_notes", "")

    conn = get_db()
    current = conn.execute(
        "SELECT severity, containment_status, ip FROM incidents WHERE id=?",
        (incident_id,),
    ).fetchone()
    manual_change = bool(current) and current["severity"] != severity
    old_status = normalize_manual_status(current["containment_status"]) if current else "Aucun"
    inc_ip = current["ip"] if current else ""

    conn.execute(
        """
        UPDATE incidents
        SET severity=?, tlp=?, pap=?, assignee=?, containment_status=?, analyst_notes=?,
            severity_locked = CASE WHEN ? THEN 1 ELSE severity_locked END
        WHERE id=?
        """,
        (severity, tlp, pap, assignee, containment_status, notes, 1 if manual_change else 0, incident_id),
    )
    extra = " | sévérité modifiée manuellement" if manual_change else ""
    log_event(
        conn,
        incident_id,
        assignee,
        "Mise à jour de la qualification",
        f"Sévérité={severity.upper()} | TLP={tlp} | PAP={pap} | Statut={containment_status}{extra}",
    )
    conn.commit()
    conn.close()

    try:
        valid_ip = str(ipaddress.ip_address(str(inc_ip).strip()))
    except ValueError:
        valid_ip = ""

    if valid_ip:
        if containment_status == PERMANENT_STATUS and old_status != PERMANENT_STATUS:
            apply_containment(incident_id, valid_ip, "block")
        elif old_status == PERMANENT_STATUS and containment_status != PERMANENT_STATUS:
            apply_containment(incident_id, valid_ip, "unblock")

    return redirect(url_for("web.incident_detail", incident_id=incident_id, msg="saved"))


@web_bp.route("/incidents/<int:incident_id>/tasks", methods=["POST"])
def add_task(incident_id: int):
    title = request.form.get("title", "").strip()
    if title:
        conn = get_db()
        conn.execute(
            "INSERT INTO incident_tasks (incident_id, title, done, created_at) VALUES (?, ?, 0, ?)",
            (incident_id, title, now_utc()),
        )
        log_event(conn, incident_id, "Analyste SOC", "Tâche ajoutée", title)
        conn.commit()
        conn.close()
    return redirect(url_for("web.incident_detail", incident_id=incident_id))


@web_bp.route("/incidents/<int:incident_id>/tasks/<int:task_id>/toggle", methods=["POST"])
def toggle_task(incident_id: int, task_id: int):
    conn = get_db()
    task = conn.execute(
        "SELECT title, done FROM incident_tasks WHERE id=? AND incident_id=?",
        (task_id, incident_id),
    ).fetchone()
    if task:
        new_state = 0 if task["done"] else 1
        conn.execute("UPDATE incident_tasks SET done=? WHERE id=?", (new_state, task_id))
        state_label = "Tâche terminée" if new_state else "Tâche réouverte"
        log_event(conn, incident_id, "Analyste SOC", state_label, task["title"])
        conn.commit()
    conn.close()
    return redirect(url_for("web.incident_detail", incident_id=incident_id))


@web_bp.route("/allowlist")
def allowlist_page():
    conn = get_db()
    counts = get_counts(conn)
    rows = conn.execute("SELECT * FROM allowlist ORDER BY id DESC").fetchall()
    conn.close()
    return render_template(
        "allowlist.html",
        entries=rows,
        counts=counts,
        current_filter="allowlist",
        msg=request.args.get("msg", ""),
    )


@web_bp.route("/allowlist/add", methods=["POST"])
def allowlist_add():
    cidr = request.form.get("cidr", "").strip()
    label = request.form.get("label", "").strip() or "Ajout manuel"
    conn = get_db()
    result = add_to_allowlist(conn, cidr, label, "Analyste SOC")
    conn.commit()
    conn.close()
    if result is None:
        msg = "invalid"
    elif result[1]:
        msg = "added"
    else:
        msg = "exists"
    return redirect(url_for("web.allowlist_page", msg=msg))


@web_bp.route("/allowlist/<int:entry_id>/delete", methods=["POST"])
def allowlist_delete(entry_id: int):
    conn = get_db()
    conn.execute("DELETE FROM allowlist WHERE id=?", (entry_id,))
    conn.commit()
    conn.close()
    return redirect(url_for("web.allowlist_page", msg="deleted"))


@web_bp.route("/export")
def export_csv():
    conn = get_db()
    rows = conn.execute("SELECT * FROM incidents ORDER BY id DESC").fetchall()
    fail2ban_states = get_fail2ban_state_map(conn, rows)
    affected_agents_map = get_affected_agents_map(conn, rows)

    output = io.StringIO()
    writer = csv.writer(output, delimiter=';', quoting=csv.QUOTE_MINIMAL)

    writer.writerow([
        "ID", "Date Création", "Statut", "Sévérité", "IP Source", "Pays", "FAI",
        "Règle ID", "Description Règle", "Niveau Wazuh", "Agents concernés",
        "Compte ciblé", "Connexion réussie", "Occurrences", "Verdict",
        "Statut confinement", "Blocage auto actif", "Serveurs bloquants"
    ])

    for r in rows:
        f2b = fail2ban_states.get(r["ip"], {})
        manual = normalize_manual_status(r["containment_status"])
        agents_str = ", ".join(affected_agents_map.get(r["id"], [r["agent_name"] or "-"]))
        writer.writerow([csv_safe(v) for v in (
            r["id"], r["created_at"], r["status"], r["severity"], r["ip"],
            r["country"], r["isp"], r["rule_id"], r["rule_description"],
            r["rule_level"], agents_str, r["targeted_user"],
            r["login_success"], r["occurrences"], r["resolution_status"],
            manual,
            "Oui" if f2b.get("blocked") else "Non",
            ", ".join(f2b["servers"]) if f2b.get("servers") else "",
        )])

    conn.close()
    output.seek(0)
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment;filename=export_soc_tickets.csv"}
    )


@web_bp.route("/stats")
def stats_page():
    conn = get_db()
    mttr = calculate_mttr(conn)

    sev_rows = conn.execute(
        "SELECT LOWER(COALESCE(severity, 'medium')) AS sev, COUNT(*) AS count FROM incidents GROUP BY sev"
    ).fetchall()
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for r in sev_rows:
        sev_counts[r["sev"]] = r["count"]

    total_tickets = sum(sev_counts.values())
    total_occurrences = conn.execute("SELECT COALESCE(SUM(occurrences), 0) FROM incidents").fetchone()[0] or 0

    verdict_rows = conn.execute(
        "SELECT resolution_status, COUNT(*) AS count FROM incidents WHERE status='closed' GROUP BY resolution_status"
    ).fetchall()
    verdict_counts = {r["resolution_status"] or "Non défini": r["count"] for r in verdict_rows}

    top_ips = conn.execute(
        "SELECT ip, COUNT(*) AS count FROM incidents WHERE ip IS NOT NULL AND ip != '' AND ip != 'Unknown' GROUP BY ip ORDER BY count DESC LIMIT 5"
    ).fetchall()
    top_agents = conn.execute(
        """
        SELECT COALESCE(NULLIF(TRIM(agent_name), ''), 'Inconnu') AS agent_label, COUNT(*) AS count
        FROM incidents
        GROUP BY agent_label
        ORDER BY count DESC
        LIMIT 3
        """
    ).fetchall()
    top_users = conn.execute(
        "SELECT targeted_user, COUNT(*) AS count FROM incidents WHERE targeted_user IS NOT NULL AND TRIM(targeted_user) != '' GROUP BY targeted_user ORDER BY count DESC LIMIT 5"
    ).fetchall()

    date_rows = conn.execute(
        """
        SELECT substr(created_at, 1, 10) AS day, COUNT(*) AS cnt
        FROM incidents
        WHERE created_at != ''
        GROUP BY day
        ORDER BY day DESC
        LIMIT 14
        """
    ).fetchall()
    days_sorted = sorted(r["day"] for r in date_rows if r["day"])

    created_by_day = {r["day"]: r["cnt"] for r in date_rows if r["day"]}
    closed_rows = conn.execute(
        """
        SELECT substr(closed_at, 1, 10) AS day, COUNT(*) AS cnt
        FROM incidents
        WHERE status='closed' AND closed_at != ''
        GROUP BY day
        """
    ).fetchall()
    closed_by_day = {r["day"]: r["cnt"] for r in closed_rows if r["day"]}

    trend_labels = days_sorted
    trend_created = [created_by_day.get(d, 0) for d in days_sorted]
    trend_closed = [closed_by_day.get(d, 0) for d in days_sorted]

    status_sev_rows = conn.execute(
        """
        SELECT LOWER(COALESCE(severity, 'medium')) AS sev,
               SUM(CASE WHEN status='open' THEN 1 ELSE 0 END) AS open_cnt,
               SUM(CASE WHEN status='closed' THEN 1 ELSE 0 END) AS closed_cnt
        FROM incidents
        GROUP BY sev
        """
    ).fetchall()
    sev_order = ["critical", "high", "medium", "low"]
    status_map = {r["sev"]: (r["open_cnt"] or 0, r["closed_cnt"] or 0) for r in status_sev_rows}
    stack_labels = ["Critique", "Haute", "Moyenne", "Basse"]
    stack_open = [status_map.get(s, (0, 0))[0] for s in sev_order]
    stack_closed = [status_map.get(s, (0, 0))[1] for s in sev_order]

    counts = get_counts(conn)
    conn.close()

    chart_data = {
        "sev_labels": ["Critique", "Haute", "Moyenne", "Basse"],
        "sev_values": [
            sev_counts.get("critical", 0),
            sev_counts.get("high", 0),
            sev_counts.get("medium", 0),
            sev_counts.get("low", 0),
        ],
        "verdict_labels": list(verdict_counts.keys()),
        "verdict_values": list(verdict_counts.values()),
        "trend_labels": trend_labels,
        "trend_created": trend_created,
        "trend_closed": trend_closed,
        "stack_labels": stack_labels,
        "stack_open": stack_open,
        "stack_closed": stack_closed,
        "agents_labels": [r["agent_label"] for r in top_agents],
        "agents_values": [r["count"] for r in top_agents],
    }

    return render_template(
        "stats.html",
        counts=counts,
        current_filter="stats",
        mttr=mttr,
        total_tickets=total_tickets,
        total_occurrences=total_occurrences,
        sev_counts=sev_counts,
        verdict_counts=verdict_counts,
        top_ips=top_ips,
        top_agents=top_agents,
        top_users=top_users,
        chart_data_json=json.dumps(chart_data),
    )


@web_bp.route("/")
def dashboard():
    flt = request.args.get("filter", "all").lower()
    if flt not in {"all", "open", "closed"}:
        flt = "all"

    query = request.args.get("q", "").strip()
    severity = request.args.get("severity", "").strip()
    sort = request.args.get("sort", "id_desc")
    page = max(1, to_int(request.args.get("page", 1), default=1))

    conn = get_db()
    counts = get_counts(conn)

    where_sql = " WHERE 1=1"
    params = []

    if flt == "open":
        where_sql += " AND status='open'"
    elif flt == "closed":
        where_sql += " AND status='closed'"

    if query:
        where_sql += """
            AND (
                ip LIKE ?
                OR rule_description LIKE ?
                OR agent_name LIKE ?
                OR targeted_user LIKE ?
                OR ip IN (SELECT ip FROM containment_events WHERE server LIKE ?)
            )
        """
        like_q = f"%{query}%"
        params.extend([like_q, like_q, like_q, like_q, like_q])

    if severity:
        where_sql += " AND severity=?"
        params.append(severity)

    filtered_total = conn.execute("SELECT COUNT(*) FROM incidents" + where_sql, params).fetchone()[0]
    total_pages = max(1, math.ceil(filtered_total / PER_PAGE))
    if page > total_pages:
        page = total_pages
    offset = (page - 1) * PER_PAGE

    if sort == "id_asc":
        order_sql = " ORDER BY id ASC"
    elif sort == "sev_desc":
        order_sql = " ORDER BY CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END DESC, id DESC"
    elif sort == "last_seen":
        order_sql = " ORDER BY last_seen DESC"
    else:
        order_sql = " ORDER BY id DESC"

    sql = "SELECT * FROM incidents" + where_sql + order_sql + " LIMIT ? OFFSET ?"
    rows = conn.execute(sql, params + [PER_PAGE, offset]).fetchall()
    fail2ban_states = get_fail2ban_state_map(conn, rows)
    affected_agents_map = get_affected_agents_map(conn, rows)
    conn.close()

    return render_template(
        "dashboard.html",
        incidents=rows,
        counts=counts,
        current_filter=flt,
        query=query,
        severity=severity,
        sort=sort,
        page=page,
        per_page=PER_PAGE,
        total_pages=total_pages,
        filtered_total=filtered_total,
        msg=request.args.get("msg", ""),
        case_id=request.args.get("case_id", ""),
        next_view="dashboard",
        fail2ban_states=fail2ban_states,
        affected_agents_map=affected_agents_map,
        normalize_manual_status=normalize_manual_status,
    )


@web_bp.route("/incidents/<int:incident_id>")
def incident_detail(incident_id: int):
    conn = get_db()
    row = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
    if row is None:
        conn.close()
        return redirect(url_for("web.dashboard"))
    counts = get_counts(conn)
    tasks = conn.execute(
        "SELECT * FROM incident_tasks WHERE incident_id=? ORDER BY id ASC", (incident_id,)
    ).fetchall()
    events = conn.execute(
        "SELECT * FROM incident_events WHERE incident_id=? ORDER BY id DESC", (incident_id,)
    ).fetchall()
    logs = conn.execute(
        "SELECT * FROM incident_logs WHERE incident_id=? ORDER BY id DESC LIMIT 20", (incident_id,)
    ).fetchall()

    c_history = []
    if row["ip"] != "Unknown":
        c_history = conn.execute(
            "SELECT * FROM containment_events WHERE ip=? ORDER BY id DESC LIMIT 20", (row["ip"],)
        ).fetchall()

    stat_rows = conn.execute(
        "SELECT targeted_user, ssh_port, failure_type FROM incident_logs WHERE incident_id=?",
        (incident_id,),
    ).fetchall()
    evidence = {
        "logged": len(stat_rows),
        "users": Counter(r["targeted_user"] for r in stat_rows if r["targeted_user"]).most_common(5),
        "failures": Counter(r["failure_type"] for r in stat_rows if r["failure_type"]).most_common(5),
        "ports": len({r["ssh_port"] for r in stat_rows if r["ssh_port"]}),
    }
    allowlisted = is_allowlisted(conn, row["ip"])
    fail2ban_info = get_fail2ban_info(conn, row["ip"])
    affected_agents = get_affected_agents(conn, row["ip"], row["agent_name"])
    conn.close()

    return render_template(
        "detail.html",
        inc=row,
        tasks=tasks,
        events=events,
        logs=logs,
        evidence=evidence,
        c_history=c_history,
        allowlisted=allowlisted,
        counts=counts,
        containment_statuses=CONTAINMENT_STATUSES,
        current_filter="all",
        msg=request.args.get("msg", ""),
        next_view="detail",
        fail2ban_info=fail2ban_info,
        affected_agents=affected_agents,
        normalize_manual_status=normalize_manual_status,
    )
