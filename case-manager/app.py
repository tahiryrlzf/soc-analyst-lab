import os
import sqlite3
from datetime import datetime, timezone, timedelta
from flask import Flask, jsonify, redirect, render_template_string, request, url_for

app = Flask(__name__)
DB_PATH = "/app/data/incidents.db"


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def log_event(conn, incident_id: int, actor: str, action: str, details: str = ""):
    conn.execute(
        "INSERT INTO incident_events (incident_id, created_at, actor, action, details) VALUES (?, ?, ?, ?, ?)",
        (incident_id, now_utc(), actor, action, details),
    )


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = get_db()
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT,
            last_seen TEXT DEFAULT '',
            closed_at TEXT DEFAULT '',
            ip TEXT,
            country TEXT,
            isp TEXT,
            rule_description TEXT,
            severity TEXT DEFAULT 'medium',
            tlp TEXT DEFAULT 'AMBER',
            pap TEXT DEFAULT 'AMBER',
            assignee TEXT DEFAULT 'Analyste SOC N1',
            raw_text TEXT DEFAULT '',
            analyst_notes TEXT DEFAULT '',
            resolution_status TEXT DEFAULT '',
            resolution_summary TEXT DEFAULT '',
            status TEXT DEFAULT 'open',
            occurrences INTEGER DEFAULT 1
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS incident_tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            done INTEGER DEFAULT 0,
            created_at TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS incident_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id INTEGER NOT NULL,
            created_at TEXT,
            actor TEXT,
            action TEXT,
            details TEXT DEFAULT ''
        )
        """
    )

    existing_cols = {
        row["name"] for row in conn.execute("PRAGMA table_info(incidents)").fetchall()
    }
    migrations = {
        "closed_at": "ALTER TABLE incidents ADD COLUMN closed_at TEXT DEFAULT ''",
        "severity": "ALTER TABLE incidents ADD COLUMN severity TEXT DEFAULT 'medium'",
        "tlp": "ALTER TABLE incidents ADD COLUMN tlp TEXT DEFAULT 'AMBER'",
        "pap": "ALTER TABLE incidents ADD COLUMN pap TEXT DEFAULT 'AMBER'",
        "assignee": "ALTER TABLE incidents ADD COLUMN assignee TEXT DEFAULT 'Analyste SOC N1'",
        "analyst_notes": "ALTER TABLE incidents ADD COLUMN analyst_notes TEXT DEFAULT ''",
        "resolution_status": "ALTER TABLE incidents ADD COLUMN resolution_status TEXT DEFAULT ''",
        "resolution_summary": "ALTER TABLE incidents ADD COLUMN resolution_summary TEXT DEFAULT ''",
        "occurrences": "ALTER TABLE incidents ADD COLUMN occurrences INTEGER DEFAULT 1",
        "last_seen": "ALTER TABLE incidents ADD COLUMN last_seen TEXT DEFAULT ''",
    }
    for col, sql in migrations.items():
        if col not in existing_cols:
            conn.execute(sql)

    conn.commit()
    conn.close()


def wants_html() -> bool:
    if request.form:
        return True
    best = request.accept_mimetypes.best_match(["application/json", "text/html"])
    return best == "text/html" and (
        request.accept_mimetypes["text/html"] > request.accept_mimetypes["application/json"]
    )


# --- API JSON (Shuffle / SOAR) ---
@app.route("/incidents", methods=["POST"])
def create_incident():
    data = request.get_json(force=True, silent=True) or {}
    
    # --- 1. Récupération de l'adresse IP depuis l'événement. ---
    ip_val = str(data.get("ip", "")).strip()
    nested = data.get("data")
    
    if not ip_val or ip_val in ["0.0.0.0", "Unknown"]:
        ip_val = str(data.get("src_ip", "")).strip()
    if not ip_val or ip_val in ["0.0.0.0", "Unknown"]:
        ip_val = str(nested.get("srcip", "")).strip() if isinstance(nested, dict) else ""
    if not ip_val or ip_val == "0.0.0.0":
        ip_val = "Unknown"

    rule_val = str(data.get("rule_description", ""))
    
    severity = str(data.get("severity", "medium")).lower()
    if severity not in {"low", "medium", "high", "critical"}:
        severity = "medium"
    tlp = str(data.get("tlp", "AMBER")).upper()
    if tlp not in {"WHITE", "GREEN", "AMBER", "RED"}:
        tlp = "AMBER"
    pap = str(data.get("pap", "AMBER")).upper()
    if pap not in {"WHITE", "GREEN", "AMBER", "RED"}:
        pap = "AMBER"

    conn = get_db()
    ts = now_utc()
    
    # --- 2. Évite de créer plusieurs tickets pour une même IP et une même règle sur une heure. ---
    one_hour_ago = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S UTC")
    existing = conn.execute(
        """
        SELECT id, occurrences FROM incidents
        WHERE ip = ? AND rule_description = ? AND status = 'open'
          AND COALESCE(NULLIF(last_seen, ''), created_at) >= ?
        ORDER BY id DESC LIMIT 1
        """,
        (ip_val, rule_val, one_hour_ago),
    ).fetchone()

    if existing:
        new_occ = (existing["occurrences"] or 1) + 1
        conn.execute(
            "UPDATE incidents SET occurrences = ?, last_seen = ? WHERE id = ?",
            (new_occ, ts, existing["id"]),
        )
        log_event(
            conn,
            existing["id"],
            "Shuffle SOAR",
            "Alerte similaire reçue",
            f"Déduplication : occurrence n°{new_occ} pour l'IP {ip_val} (Règle : {rule_val}).",
        )
        conn.commit()
        conn.close()
        return jsonify({"success": True, "id": existing["id"], "message": "Deduplicated"}), 200

    # --- 3. Création du ticket dans la base de données SQLite. ---
    conn.execute(
        """
        INSERT INTO incidents (
            created_at, last_seen, ip, country, isp, rule_description, severity, tlp, pap,
            assignee, raw_text, analyst_notes, status, occurrences
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', 1)
        """,
        (
            ts,
            ts,
            ip_val,
            str(data.get("country", "")),
            str(data.get("isp", "")),
            rule_val,
            severity,
            tlp,
            pap,
            str(data.get("assignee", "Analyste SOC N1")),
            str(data.get("raw_text", "")),
            str(data.get("analyst_notes", "")),
        ),
    )
    new_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]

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

    log_event(
        conn,
        new_id,
        "Shuffle SOAR",
        "Ticket créé automatiquement",
        f"Règle : {rule_val} | IP : {ip_val}",
    )
    conn.commit()
    conn.close()
    return jsonify({"success": True, "id": new_id}), 201


@app.route("/incidents", methods=["GET"])
def list_incidents():
    conn = get_db()
    rows = conn.execute("SELECT * FROM incidents ORDER BY id DESC").fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route("/incidents/<int:incident_id>/close", methods=["POST"])
def close_incident(incident_id: int):
    data = request.form if request.form else (request.get_json(silent=True) or {})
    res_status = str(data.get("resolution_status", "Vrai positif")).strip() or "Vrai positif"
    res_summary = str(data.get("resolution_summary", "")).strip()
    next_view = str(data.get("next", "dashboard"))

    conn = get_db()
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
    conn.commit()
    conn.close()

    if wants_html():
        if next_view == "detail":
            return redirect(url_for("incident_detail", incident_id=incident_id, msg="closed"))
        return redirect(url_for("dashboard", msg="closed", case_id=incident_id))
    return jsonify({"success": True, "status": "closed", "resolution_status": res_status})


@app.route("/incidents/<int:incident_id>/reopen", methods=["POST"])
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
            return redirect(url_for("incident_detail", incident_id=incident_id, msg="reopened"))
        return redirect(url_for("dashboard", msg="reopened", case_id=incident_id))
    return jsonify({"success": True, "status": "open"})


@app.route("/incidents/<int:incident_id>/update", methods=["POST"])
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
    assignee = request.form.get("assignee", "Analyste SOC N1").strip() or "Analyste SOC N1"
    notes = request.form.get("analyst_notes", "")

    conn = get_db()
    conn.execute(
        """
        UPDATE incidents
        SET severity=?, tlp=?, pap=?, assignee=?, analyst_notes=?
        WHERE id=?
        """,
        (severity, tlp, pap, assignee, notes, incident_id),
    )
    log_event(
        conn,
        incident_id,
        assignee,
        "Mise à jour de la qualification",
        f"Sévérité={severity.upper()} | TLP={tlp} | PAP={pap}",
    )
    conn.commit()
    conn.close()
    return redirect(url_for("incident_detail", incident_id=incident_id, msg="saved"))


@app.route("/incidents/<int:incident_id>/tasks", methods=["POST"])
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
    return redirect(url_for("incident_detail", incident_id=incident_id))


@app.route("/incidents/<int:incident_id>/tasks/<int:task_id>/toggle", methods=["POST"])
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
    return redirect(url_for("incident_detail", incident_id=incident_id))


# --- Styles & Templates ---
BASE_CSS = """
<style>
  :root {
    --bg: #0b0f14;
    --sidebar: #11161d;
    --panel: #161c24;
    --panel-2: #1d2530;
    --border: #2a3441;
    --text: #e6edf3;
    --muted: #8b949e;
    --accent: #3b82f6;
    --open: #ef4444;
    --closed: #22c55e;
    --crit: #f87171;
    --high: #fb923c;
    --med: #facc15;
    --low: #60a5fa;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: Inter, Segoe UI, Arial, sans-serif;
    background: var(--bg);
    color: var(--text);
    display: flex;
    min-height: 100vh;
  }
  .sidebar {
    width: 230px;
    background: var(--sidebar);
    border-right: 1px solid var(--border);
    padding: 18px 14px;
    display: flex;
    flex-direction: column;
    gap: 8px;
    flex-shrink: 0;
  }
  .logo {
    font-size: 16px;
    font-weight: 700;
    padding: 6px 10px 14px;
    border-bottom: 1px solid var(--border);
    margin-bottom: 6px;
  }
  .logo small { display: block; color: var(--muted); font-weight: 400; font-size: 11px; margin-top: 3px; }
  .nav-item {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 9px 12px;
    border-radius: 6px;
    color: var(--muted);
    text-decoration: none;
    font-size: 13px;
    font-weight: 500;
  }
  .nav-item:hover, .nav-item.active { background: var(--panel-2); color: var(--text); }
  .nav-count {
    font-size: 11px;
    background: var(--panel);
    border: 1px solid var(--border);
    padding: 1px 7px;
    border-radius: 999px;
  }
  .main { flex: 1; display: flex; flex-direction: column; min-width: 0; }
  .topbar {
    height: 54px;
    background: var(--sidebar);
    border-bottom: 1px solid var(--border);
    padding: 0 24px;
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .content { padding: 22px 24px; max-width: 1400px; width: 100%; }
  .banner {
    padding: 10px 14px;
    border-radius: 6px;
    margin-bottom: 16px;
    font-size: 13px;
    border: 1px solid rgba(34, 197, 94, 0.4);
    background: rgba(34, 197, 94, 0.12);
    color: #86efac;
  }
  .stats {
    display: grid;
    grid-template-columns: repeat(4, minmax(140px, 1fr));
    gap: 12px;
    margin-bottom: 18px;
  }
  .card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 14px 16px;
  }
  .card .label { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.4px; }
  .card .val { font-size: 24px; font-weight: 700; margin-top: 6px; }
  table {
    width: 100%;
    border-collapse: collapse;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow: hidden;
  }
  th, td {
    padding: 11px 12px;
    border-bottom: 1px solid var(--border);
    text-align: left;
    font-size: 13px;
    vertical-align: middle;
  }
  th { background: var(--panel-2); color: var(--muted); font-size: 11px; text-transform: uppercase; }
  tr:hover td { background: rgba(59, 130, 246, 0.05); }
  a.link { color: #60a5fa; text-decoration: none; font-weight: 600; }
  a.link:hover { text-decoration: underline; }
  .pill {
    display: inline-block;
    padding: 3px 9px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
  }
  .st-open { background: rgba(239, 68, 68, 0.15); color: var(--open); border: 1px solid rgba(239, 68, 68, 0.4); }
  .st-closed { background: rgba(34, 197, 94, 0.15); color: var(--closed); border: 1px solid rgba(34, 197, 94, 0.4); }
  .tlp-WHITE { background: #e5e7eb; color: #111; }
  .tlp-GREEN { background: rgba(34, 197, 94, 0.2); color: #4ade80; border: 1px solid #22c55e; }
  .tlp-AMBER { background: rgba(245, 158, 11, 0.2); color: #fbbf24; border: 1px solid #f59e0b; }
  .tlp-RED { background: rgba(239, 68, 68, 0.2); color: #f87171; border: 1px solid #ef4444; }
  .sev-critical { color: var(--crit); font-weight: 700; }
  .sev-high { color: var(--high); font-weight: 700; }
  .sev-medium { color: var(--med); font-weight: 600; }
  .sev-low { color: var(--low); }
  button, select, input[type="text"], textarea {
    font-family: inherit;
    background: var(--panel-2);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    font-size: 13px;
  }
  button { padding: 6px 12px; cursor: pointer; font-weight: 600; }
  button:hover { border-color: var(--accent); }
  .btn-primary { background: var(--accent); border-color: var(--accent); color: #fff; }
  .btn-close { border-color: rgba(34, 197, 94, 0.5); color: var(--closed); }
  .btn-reopen { border-color: rgba(239, 68, 68, 0.5); color: var(--open); }
  .grid-2 { display: grid; grid-template-columns: 1.1fr 0.9fr; gap: 16px; }
  .obs-box {
    display: inline-block;
    background: var(--bg);
    border: 1px solid var(--border);
    padding: 4px 9px;
    border-radius: 5px;
    font-family: monospace;
    font-size: 12px;
  }
  pre {
    background: var(--bg);
    border: 1px solid var(--border);
    padding: 12px;
    border-radius: 6px;
    overflow-x: auto;
    font-size: 12px;
    white-space: pre-wrap;
    word-break: break-word;
  }
  .timeline-item {
    border-left: 2px solid var(--accent);
    padding-left: 12px;
    margin-bottom: 12px;
  }
  .timeline-meta { font-size: 11px; color: var(--muted); }
  .modal-backdrop {
    display: none;
    position: fixed;
    inset: 0;
    background: rgba(0, 0, 0, 0.72);
    align-items: center;
    justify-content: center;
    z-index: 50;
  }
  .modal {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    width: 100%;
    max-width: 480px;
    padding: 20px;
  }
  .occ-badge {
    background: var(--accent);
    color: #fff;
    padding: 2px 6px;
    border-radius: 4px;
    font-size: 10px;
    margin-left: 6px;
    vertical-align: middle;
  }
  @media (max-width: 900px) {
    body { flex-direction: column; }
    .sidebar { width: 100%; }
    .stats { grid-template-columns: repeat(2, 1fr); }
    .grid-2 { grid-template-columns: 1fr; }
  }
</style>
"""

SIDEBAR_HTML = """
<aside class="sidebar">
  <div class="logo">
    🛡️ SOC Case Manager
    <small>SIRP léger • Shuffle + Wazuh</small>
  </div>
  <a class="nav-item {{ 'active' if current_filter=='open' else '' }}" href="/?filter=open">
    <span>Tickets ouverts</span>
    <span class="nav-count">{{ counts.open }}</span>
  </a>
  <a class="nav-item {{ 'active' if current_filter=='closed' else '' }}" href="/?filter=closed">
    <span>Tickets clôturés</span>
    <span class="nav-count">{{ counts.closed }}</span>
  </a>
  <a class="nav-item {{ 'active' if current_filter=='all' else '' }}" href="/?filter=all">
    <span>Tous les tickets</span>
    <span class="nav-count">{{ counts.total }}</span>
  </a>
</aside>
"""

CLOSE_MODAL_JS = """
<div id="closeModal" class="modal-backdrop">
  <div class="modal">
    <h3 style="margin-top:0;">Clôturer le ticket <span id="modalCaseLabel"></span></h3>
    <form id="closeForm" method="post">
      <input type="hidden" name="next" value="{{ next_view }}">
      <div style="margin-bottom:12px;">
        <label style="display:block; font-size:12px; color:var(--muted); margin-bottom:5px;">Verdict / Statut de résolution</label>
        <select name="resolution_status" style="width:100%; padding:8px;">
          <option value="Vrai positif">Vrai positif (Incident confirmé)</option>
          <option value="Faux positif">Faux positif (Activité légitime)</option>
          <option value="Doublon">Doublon (Déjà traité)</option>
          <option value="Bénin / Informatif">Bénin / Informatif</option>
        </select>
      </div>
      <div style="margin-bottom:14px;">
        <label style="display:block; font-size:12px; color:var(--muted); margin-bottom:5px;">Compte-rendu de clôture (obligatoire pour traçabilité)</label>
        <textarea name="resolution_summary" rows="4" required placeholder="Ex : IP bloquée sur le pare-feu, aucune compromission constatée." style="width:100%; padding:8px;"></textarea>
      </div>
      <div style="display:flex; justify-content:flex-end; gap:8px;">
        <button type="button" onclick="closeCloseModal()">Annuler</button>
        <button type="submit" class="btn-primary">Confirmer la clôture</button>
      </div>
    </form>
  </div>
</div>
<script>
  function openCloseModal(id) {
    document.getElementById('modalCaseLabel').textContent = '#' + id;
    document.getElementById('closeForm').action = '/incidents/' + id + '/close';
    document.getElementById('closeModal').style.display = 'flex';
  }
  function closeCloseModal() {
    document.getElementById('closeModal').style.display = 'none';
  }
</script>
"""

DASHBOARD_HTML = (
    """
<!doctype html>
<html lang="fr">
<head>
  <meta charset="utf-8">
  <title>SOC Case Manager — File des tickets</title>
  """
    + BASE_CSS
    + """
</head>
<body>
  """
    + SIDEBAR_HTML
    + """
  <div class="main">
    <div class="topbar">
      <strong>Console de gestion d'incidents SOC</strong>
      <a class="link" href="/?filter={{ current_filter }}">Actualiser</a>
    </div>
    <div class="content">
      {% if msg == 'closed' %}
      <div class="banner">✅ Le ticket <strong>#{{ case_id }}</strong> a été marqué comme <strong>CLÔTURÉ</strong> avec son verdict de résolution.</div>
      {% elif msg == 'reopened' %}
      <div class="banner">🔄 Le ticket <strong>#{{ case_id }}</strong> a été <strong>RÉOUVERT</strong> et replacé dans la file active.</div>
      {% endif %}

      <div class="stats">
        <div class="card"><div class="label">Total tickets</div><div class="val">{{ counts.total }}</div></div>
        <div class="card"><div class="label">En cours (Ouverts)</div><div class="val" style="color:var(--open)">{{ counts.open }}</div></div>
        <div class="card"><div class="label">Clôturés</div><div class="val" style="color:var(--closed)">{{ counts.closed }}</div></div>
        <div class="card"><div class="label">Haute / Critique</div><div class="val" style="color:var(--high)">{{ counts.high_crit }}</div></div>
      </div>

      <table>
        <thead>
          <tr>
            <th>Ticket</th>
            <th>Sévérité</th>
            <th>TLP</th>
            <th>Titre / Règle Wazuh</th>
            <th>Observable IP</th>
            <th>Statut</th>
            <th>Résolution</th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody>
          {% for i in incidents %}
          <tr>
            <td><a class="link" href="/incidents/{{ i.id }}">#{{ i.id }}</a><div style="font-size:11px;color:var(--muted);">{{ i.created_at }}</div></td>
            <td><span class="sev-{{ i.severity }}">{{ i.severity|upper }}</span></td>
            <td><span class="pill tlp-{{ i.tlp }}">{{ i.tlp }}</span></td>
            <td>
              <a class="link" href="/incidents/{{ i.id }}">{{ i.rule_description or 'Alerte sans titre' }}</a>
              {% if i.occurrences and i.occurrences > 1 %}
              <span class="occ-badge">x{{ i.occurrences }}</span>
              {% endif %}
              <div style="font-size:11px;color:var(--muted);">{{ i.country or '-' }} • {{ i.isp or '-' }}</div>
            </td>
            <td><span class="obs-box">{{ i.ip or '-' }}</span></td>
            <td>
              {% if i.status == 'open' %}
              <span class="pill st-open">Ouvert</span>
              {% else %}
              <span class="pill st-closed">Clôturé</span>
              {% endif %}
            </td>
            <td>
              {% if i.status == 'closed' %}
              <strong>{{ i.resolution_status or 'Clôturé' }}</strong>
              <div style="font-size:11px;color:var(--muted);">{{ i.closed_at }}</div>
              {% else %}
              <span style="color:var(--muted);font-size:12px;">En investigation</span>
              {% endif %}
            </td>
            <td style="white-space:nowrap;">
              {% if i.status == 'open' %}
              <button type="button" class="btn-close" onclick="openCloseModal({{ i.id }})">Clôturer</button>
              {% else %}
              <form method="post" action="/incidents/{{ i.id }}/reopen" style="display:inline;">
                <input type="hidden" name="next" value="dashboard">
                <button class="btn-reopen" type="submit">Rouvrir</button>
              </form>
              {% endif %}
              <a class="link" style="margin-left:8px;font-size:12px;" href="/incidents/{{ i.id }}">Ouvrir</a>
            </td>
          </tr>
          {% else %}
          <tr><td colspan="8" style="text-align:center;color:var(--muted);padding:24px;">Aucun ticket dans cette vue.</td></tr>
          {% endfor %}
        </tbody>
      </table>
    </div>
  </div>
  """
    + CLOSE_MODAL_JS
    + """
</body>
</html>
"""
)

DETAIL_HTML = (
    """
<!doctype html>
<html lang="fr">
<head>
  <meta charset="utf-8">
  <title>Ticket #{{ inc.id }} — SOC Case Manager</title>
  """
    + BASE_CSS
    + """
</head>
<body>
  """
    + SIDEBAR_HTML
    + """
  <div class="main">
    <div class="topbar">
      <div style="display:flex;align-items:center;gap:10px;">
        <a class="link" href="/">← Retour</a>
        <span>|</span>
        <strong>Ticket #{{ inc.id }} — {{ inc.rule_description or 'Alerte SOC' }}</strong>
        {% if inc.occurrences and inc.occurrences > 1 %}
        <span class="occ-badge">x{{ inc.occurrences }}</span>
        {% endif %}
        {% if inc.status == 'open' %}
        <span class="pill st-open">Ouvert</span>
        {% else %}
        <span class="pill st-closed">Clôturé</span>
        {% endif %}
      </div>
      <div>
        {% if inc.status == 'open' %}
        <button type="button" class="btn-close" onclick="openCloseModal({{ inc.id }})">Clôturer le ticket</button>
        {% else %}
        <form method="post" action="/incidents/{{ inc.id }}/reopen" style="display:inline;">
          <input type="hidden" name="next" value="detail">
          <button class="btn-reopen" type="submit">Rouvrir le ticket</button>
        </form>
        {% endif %}
      </div>
    </div>

    <div class="content">
      {% if inc.status == 'closed' %}
      <div class="banner">
        🔒 <strong>Ticket clôturé le {{ inc.closed_at }}</strong> — Verdict : <strong>{{ inc.resolution_status or 'Clôturé' }}</strong>
        {% if inc.resolution_summary %}<br>Compte-rendu : {{ inc.resolution_summary }}{% endif %}
      </div>
      {% endif %}

      <div class="grid-2" style="margin-bottom:16px;">
        <div style="display:flex;flex-direction:column;gap:16px;">
          <div class="card">
            <h3 style="margin-top:0;">Observables (IOC)</h3>
            <p><strong>IP Source :</strong> <span class="obs-box">{{ inc.ip or '-' }}</span></p>
            <p><strong>Géolocalisation :</strong> {{ inc.country or '-' }}</p>
            <p><strong>FAI / Organisation :</strong> {{ inc.isp or '-' }}</p>
            <p><strong>Occurrences :</strong> <strong style="color:var(--accent);">{{ inc.occurrences or 1 }}</strong> alerte(s)</p>
            <p><strong>Ouvert le :</strong> {{ inc.created_at }}</p>
            {% if inc.last_seen %}
            <p><strong>Dernière alerte :</strong> {{ inc.last_seen }}</p>
            {% endif %}
          </div>

          <div class="card">
            <h3 style="margin-top:0;">Tâches d'investigation ({{ tasks|selectattr('done')|list|length }}/{{ tasks|length }})</h3>
            {% for t in tasks %}
            <form method="post" action="/incidents/{{ inc.id }}/tasks/{{ t.id }}/toggle" style="display:flex;align-items:center;gap:8px;margin-bottom:8px;">
              <button type="submit" style="padding:2px 8px;">{{ '☑' if t.done else '☐' }}</button>
              <span style="{{ 'text-decoration:line-through;color:var(--muted);' if t.done else '' }}">{{ t.title }}</span>
            </form>
            {% endfor %}
            <form method="post" action="/incidents/{{ inc.id }}/tasks" style="display:flex;gap:8px;margin-top:10px;">
              <input type="text" name="title" placeholder="Ajouter une tâche SOC..." style="flex:1;padding:7px;">
              <button type="submit">Ajouter</button>
            </form>
          </div>

          <div class="card">
            <h3 style="margin-top:0;">Payload brut Wazuh / Shuffle</h3>
            <pre>{{ inc.raw_text or 'Aucune donnée brute enregistrée.' }}</pre>
          </div>
        </div>

        <div style="display:flex;flex-direction:column;gap:16px;">
          <div class="card">
            <h3 style="margin-top:0;">Qualification & Notes d'analyste</h3>
            <form method="post" action="/incidents/{{ inc.id }}/update">
              <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:10px;">
                <div>
                  <label style="font-size:12px;color:var(--muted);">Sévérité</label>
                  <select name="severity" style="width:100%;padding:7px;margin-top:4px;">
                    {% for s in ['low', 'medium', 'high', 'critical'] %}
                    <option value="{{ s }}" {{ 'selected' if inc.severity==s else '' }}>{{ s|upper }}</option>
                    {% endfor %}
                  </select>
                </div>
                <div>
                  <label style="font-size:12px;color:var(--muted);">Analyste assigné</label>
                  <input type="text" name="assignee" value="{{ inc.assignee or 'Analyste SOC N1' }}" style="width:100%;padding:7px;margin-top:4px;">
                </div>
                <div>
                  <label style="font-size:12px;color:var(--muted);">TLP</label>
                  <select name="tlp" style="width:100%;padding:7px;margin-top:4px;">
                    {% for t in ['WHITE', 'GREEN', 'AMBER', 'RED'] %}
                    <option value="{{ t }}" {{ 'selected' if inc.tlp==t else '' }}>{{ t }}</option>
                    {% endfor %}
                  </select>
                </div>
                <div>
                  <label style="font-size:12px;color:var(--muted);">PAP</label>
                  <select name="pap" style="width:100%;padding:7px;margin-top:4px;">
                    {% for p in ['WHITE', 'GREEN', 'AMBER', 'RED'] %}
                    <option value="{{ p }}" {{ 'selected' if inc.pap==p else '' }}>{{ p }}</option>
                    {% endfor %}
                  </select>
                </div>
              </div>
              <div style="margin-bottom:10px;">
                <label style="font-size:12px;color:var(--muted);">Journal d'analyse</label>
                <textarea name="analyst_notes" rows="5" style="width:100%;padding:8px;margin-top:4px;">{{ inc.analyst_notes or '' }}</textarea>
              </div>
              <button type="submit" class="btn-primary">Enregistrer la fiche</button>
            </form>
          </div>

          <div class="card">
            <h3 style="margin-top:0;">Historique / Timeline du ticket</h3>
            {% for ev in events %}
            <div class="timeline-item">
              <div><strong>{{ ev.action }}</strong></div>
              {% if ev.details %}<div style="font-size:12px;">{{ ev.details }}</div>{% endif %}
              <div class="timeline-meta">{{ ev.created_at }} • {{ ev.actor }}</div>
            </div>
            {% else %}
            <div style="color:var(--muted);font-size:12px;">Aucun événement enregistré.</div>
            {% endfor %}
          </div>
        </div>
      </div>
    </div>
  </div>
  """
    + CLOSE_MODAL_JS
    + """
</body>
</html>
"""
)


def get_counts(conn):
    all_rows = conn.execute("SELECT status, severity FROM incidents").fetchall()
    return {
        "total": len(all_rows),
        "open": sum(1 for r in all_rows if r["status"] == "open"),
        "closed": sum(1 for r in all_rows if r["status"] == "closed"),
        "high_crit": sum(1 for r in all_rows if r["severity"] in {"high", "critical"}),
    }


@app.route("/")
def dashboard():
    flt = request.args.get("filter", "all").lower()
    if flt not in {"all", "open", "closed"}:
        flt = "all"

    conn = get_db()
    counts = get_counts(conn)
    if flt == "open":
        rows = conn.execute("SELECT * FROM incidents WHERE status='open' ORDER BY id DESC").fetchall()
    elif flt == "closed":
        rows = conn.execute("SELECT * FROM incidents WHERE status='closed' ORDER BY id DESC").fetchall()
    else:
        rows = conn.execute("SELECT * FROM incidents ORDER BY id DESC").fetchall()
    conn.close()

    return render_template_string(
        DASHBOARD_HTML,
        incidents=rows,
        counts=counts,
        current_filter=flt,
        msg=request.args.get("msg", ""),
        case_id=request.args.get("case_id", ""),
        next_view="dashboard",
    )


@app.route("/incidents/<int:incident_id>")
def incident_detail(incident_id: int):
    conn = get_db()
    row = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
    if row is None:
        conn.close()
        return redirect(url_for("dashboard"))
    counts = get_counts(conn)
    tasks = conn.execute(
        "SELECT * FROM incident_tasks WHERE incident_id=? ORDER BY id ASC", (incident_id,)
    ).fetchall()
    events = conn.execute(
        "SELECT * FROM incident_events WHERE incident_id=? ORDER BY id DESC", (incident_id,)
    ).fetchall()
    conn.close()

    return render_template_string(
        DETAIL_HTML,
        inc=row,
        tasks=tasks,
        events=events,
        counts=counts,
        current_filter="all",
        next_view="detail",
    )


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000)
