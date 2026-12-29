# SOC Analyst Lab

**Technologies:** Wazuh | Suricata | Sysmon | Velociraptor | Grafana Alloy | Grafana Loki | Grafana | Shuffle SOAR | Flask | SQLite | nftables | Fail2ban | WireGuard | MITRE ATT&CK

> **Personal learning project** · Projet personnel d'apprentissage
>
> **Language / Langue :** click a language below to expand it · cliquez sur une langue ci-dessous pour la déplier.

---

<details open>
<summary><h2>English</h2></summary>

## Overview

This personal SOC lab is an operational environment deployed on real infrastructure. It is designed for learning and practicing Security Operations Center (SOC) analyst activities: detection, alert triage, enrichment, incident handling, investigation and response.

The infrastructure relies on VPS servers (Contabo) exposed to the Internet. The SSH service is accessible externally to allow remote server administration, protected by SSH key-based authentication combined with two-factor authentication (2FA).

This exposure makes it possible to collect real security events, including automated scans, authentication attempts, and suspicious bot activity. Inter-server communications transit exclusively through an encrypted private WireGuard tunnel.

## Infrastructure Architecture

The infrastructure consists of two VPS servers and a Windows 11 workstation, all interconnected through WireGuard.

| Machine | Hostname | WireGuard IP | OS |
|---|---|---|---|
| VPS 1 | `tahiry-cloud-edge-hub` | `10.10.0.1` | Debian 13.8 |
| VPS 2 | `tahiry-cloud-app` | `10.10.0.2` | Debian 13.8 |
| Workstation | `windows-11-tahiry` (Wazuh agent) · `MyLABS` (hostname) | `10.10.0.8` | Windows 11 Pro |

- **VPS 1 (SOC & Security Monitoring):** server hosting the monitoring and incident response stack:
  - **IDS:** Suricata 7.0.10 (ET Open rules).
  - **SIEM & Telemetry:** Wazuh (Manager & Agent, without Indexer or Dashboard).
  - **Log Collection / Storage / Visualization:** Grafana Alloy, Grafana Loki, Grafana (auto-provisioned dashboards).
  - **SOAR:** Shuffle.
  - **Case Management:** Custom Python application (`case-manager` using Flask + SQLite) integrated into the SOAR workflow.
  - **DFIR:** Velociraptor server.
  - **Response:** Fail2ban, nftables and a local blocking agent.

- **VPS 2 (Hosting):** server dedicated to the [tahiry-cloud-platform](https://github.com/tahiryrlzf/tahiry-cloud-platform) project, a hybrid Cloud platform focused on DevOps & DevSecOps. It is monitored by Suricata, a Wazuh agent and a Velociraptor client, and protected by Fail2ban and nftables.

- **Windows 11 workstation:** monitored with Sysmon, a Wazuh agent and a Velociraptor client; it is also the administration workstation.

## Architecture Choices & Constraints

This lab was designed with one major constraint: operating on infrastructure with limited resources (RAM/CPU). Each component was selected for its efficiency and relatively low resource footprint.

- **Wazuh (Lightweight Architecture):** Wazuh Manager and Agents are deployed without the Dashboard or OpenSearch Indexer. Alerts are processed directly by Grafana Alloy and Loki.
- **Grafana Loki:** selected over Elasticsearch for its indexing strategy (labels rather than full-text), reducing resource requirements.
- **Grafana Alloy:** used as the log collector (replacing Promtail) with a lightweight configuration.
- **SQLite + Flask:** used to build a custom, lightweight Case Manager instead of deploying a heavier incident management solution, integrated directly into the SOAR workflow.
- **Manual vs automatic response:** Fail2ban is the only automatic blocking mechanism; nftables blocking is a deliberate analyst decision taken from the Case Manager.

### Containers & memory limits (VPS 1)

| Component | Image | Memory limit | Listens on |
|---|---|---|---|
| Loki | `grafana/loki:${LOKI_VERSION}` | 512 MB | `127.0.0.1:3100` |
| Grafana | `grafana/grafana:${GRAFANA_VERSION}` | 384 MB | `127.0.0.1:3000` |
| Alloy | `grafana/alloy:${ALLOY_VERSION}` | 256 MB | `127.0.0.1:12345` (inside the container) |
| Case Manager | `python:3.12-slim` + Flask 3.0.3 | 128 MB | `127.0.0.1:8088` |

Shuffle runs its own OpenSearch 3.2.0 (`127.0.0.1:9200`), separate from Wazuh, and its apps run as Docker Swarm services.

## Data Flow Architecture

```text
[Suricata VPS1/VPS2]   [Sysmon Windows 11]   [SSH logs]
        |                      |                  |
        | eve.json             | Wazuh agent      |
        +----------------------+------------------+
                               v
                       [Wazuh Manager]
                               |
              +----------------+-----------------+
              | alerts.json                      | Webhook
              v                                  v
        [Grafana Alloy]                    [Shuffle SOAR]
              |                                  |
              v                                  +---> [Shuffle Tools] (Regex Extract IP)
           [Loki]                                |
              |                                  +---> [HTTP] (Enrichment: AbuseIPDB, OTX fallback)
              v                                  |
 [Grafana SOC Dashboard]                         +---> [HTTP] (POST to Case Manager)
                                                 v
[Fail2ban] --webhook--> [Shuffle] -->  [Flask + SQLite Case Manager]
                                                 |
                      analyst: status "Blocking (permanent)"
                                                 v
                      [Block agent] --> nftables VPS1 + VPS2
```

## Detection

### Suricata (VPS 1 and VPS 2)

- Debian 13, Suricata 7.0.10, `af-packet` capture on `eth0`, alerts written to `eve.json`.
- ET Open ruleset updated with `suricata-update` (53,722 rules loaded).
- `HOME_NET: [192.168.0.0/16,10.0.0.0/8,172.16.0.0/12,<server public IP>/32]` (covers the WireGuard tunnel and the server itself).

### Wazuh

The Manager (VPS 1) and the VPS 2 agent read Suricata's `eve.json`; the Windows agent sends Sysmon events. The Manager forwards alerts to Shuffle through a webhook integration set to **level 8**: only alerts of level 8 and above create tickets. Custom rules (`local_rules.xml`):

| Rule | Level | Purpose |
|---|---|---|
| 100300 | 12 | Suricata alert, severity 1 |
| 100301 | 8 | Suricata alert, severity 2 |
| 100302 | 5 | Suricata alert, severity 3 |
| 100100 | 15 | Successful SSH login after brute force (MITRE T1110, T1078) |
| 100001 | 5 | Test SSH authentication failure |

### Sysmon (Windows 11)

Sysmon records process creation, network connections, image loads, file and registry activity and DNS queries. The Wazuh agent ships the `Microsoft-Windows-Sysmon/Operational` event channel to the Manager. Sysmon fields (`image`, `targetFilename`, `parentImage`, `user`, `commandLine`, `hashes`) are carried into the ticket's raw extract.

## Investigation (Velociraptor)

Velociraptor server **v0.77.4** runs on VPS 1 and listens only on the WireGuard IP. Three clients are connected:

| Host (Velociraptor) | Wazuh agent name | Client ID | OS |
|---|---|---|---|
| `tahiry-cloud-app` | `tahiry-cloud-app` | `C.2feecc2309595fa3` | Debian 13.8 |
| `tahiry-cloud-edge-hub` | `tahiry-cloud-edge-hub` | `C.7d59a81dd848b8e2` | Debian 13.8 |
| `MyLABS` | `windows-11-tahiry` | `C.ed9dd7af72095ae9` | Windows 11 Pro |

The Windows client is installed from an MSI generated with `Server.Utils.CreateMSI`. It allows on-demand collection such as `Windows.Forensics.Prefetch`, `Windows.NTFS.MFT` and `Windows.System.Processes`.

## Incident Response Workflow (SOAR)

The environment automates the security alert handling process with two Shuffle workflows.

### Wazuh Alert Triage & Enrichment

1. **Detection & Trigger (Wazuh):** Wazuh detects suspicious activity (Suricata alerts, Sysmon events, repeated SSH failures) and sends a JSON payload to the Shuffle webhook.
2. **Extraction (Shuffle Tools):** a Regex block extracts the IPv4 address from the alert fields.
3. **Branching:** if an IP is found, the workflow enriches it; if not (system alerts such as Sysmon events), the ticket is created directly.
4. **Enrichment (HTTP GET):** AbuseIPDB provides the abuse score, report count, country and ISP. If AbuseIPDB does not answer, AlienVault OTX is queried instead (pulse count). API keys are stored in the Shuffle Datastore.
5. **Incident Management (HTTP POST):** the result is sent to the Case Manager (`http://case-manager:5000/incidents`), automatically opening an investigation ticket.

### Fail2ban-CaseSync

A webhook receives each Fail2ban ban/unban and posts it to the Case Manager (`/containment/event`) with the IP, tool, action, server and ban duration.

## Custom Case Manager

The Python application (`case-manager`) is a lightweight incident ticketing tool built for this lab (Flask + SQLite, Docker, reachable locally only).

- **Deduplication:** alerts with the same IP and rule within a 1-hour window are grouped into a single ticket (system alerts are also keyed by agent), incrementing an occurrence counter.
- **Reputation:** AbuseIPDB first, AlienVault OTX as fallback; local IPs and system alerts are handled separately.
- **Severity:** combines the Wazuh level (≥ 12 critical, ≥ 8 high, ≥ 5 medium) with a computed score (reputation, occurrences, privileged account targeted, successful login); a CIDR allowlist marks trusted IPs.
- **Qualification:** Severity, TLP (Traffic Light Protocol), PAP (Permissible Actions Protocol), assignee, notes and closure verdict.
- **Investigation Tasks:** default tasks (e.g., "Check IP reputation", "Correlate Wazuh logs") plus custom ones.
- **Containment:** manual statuses (firewall block temporary/permanent, EDR/Defender/AppLocker containment, network isolation, account disabled, process terminated…) and display of automatic Fail2ban bans.
- **Timeline & Audit:** logs every action taken on the ticket.
- **Statistics (Chart.js):** MTTR, open/closed ratio, created vs closed over 14 days, severity breakdown, top Wazuh agents, source IPs and targeted accounts.
- **Interface:** paginated dashboard (50 tickets per page), ticket view, allowlist management, CSV export.
- **HTTP API:** `POST /incidents`, `GET /incidents`, `POST /containment/event`.
- **Code layout:** `routes/` (web and API), `services/` (allowlist, containment, severity, parsing, metrics), `database.py`.

## Response: Fail2ban and nftables

### Fail2ban (automatic)

Active on both VPS: SSH jail with 8 failures in 600 s triggering a 72 h ban, plus a custom `shuffle-notify` action that reports each ban to Shuffle.

### nftables (manual)

When an analyst sets a ticket to **"Firewall block (permanent)"**, the Case Manager calls a local blocking agent, which updates the nftables sets on both servers.

```text
Case Manager -- POST /block, /unblock + Bearer token --> Agent (172.25.0.1:9099)
                                                          |-> nftables local (VPS 1)
                                                          '-> SSH over WireGuard (restricted key) -> soc-nft.py (VPS 2) -> nftables
```

- **Firewall:** table `inet soc_firewall` with `blocked_ipv4` / `blocked_ipv6` sets (timeout-enabled) and a `prerouting` chain at `raw` priority, so blocking applies before UFW and Docker, including on published ports. WireGuard traffic (`wg0`, UDP 51820) is always accepted.
- **Agent:** systemd service listening only on the Docker gateway, Bearer-token authentication, `/health`, `/block`, `/unblock` endpoints, persistence of blocks in `/var/lib/soc-firewall/blocked.json` (re-applied every 300 s).
- **Safeguards:** private IPs, both VPS, the WireGuard network and the allowlist are refused (agent and `soc-nft.py`); the SSH key is restricted (`restrict`, `from=`, `command=`) and only allows `add`, `del`, `get`; `nft` is run without a shell.

## Screenshots

**1. SOC Dashboard (Grafana)**
*Top 5 attacking IPs, alerts per host, SSH attempts over time, and critical Wazuh alerts enriched with MITRE ATT&CK fields.*
![SOC Dashboard](images/grafana-dashboard.png)

**2. SOAR Workflow (Shuffle)**
![Shuffle Workflow](images/shuffle-workflow.png)

**3. SOC Ticket Details (Case Manager)**
*Qualification, IOC enrichment, and investigation tasks.*
![SOC Ticket View](images/ticket-soc.png)

**4. Investigation Ticket List**
![Ticket List](images/liste-tickets.png)

**5. Connected Endpoints (Velociraptor)**
![Velociraptor Connected Clients](images/velociraptor-clients.png)

## Detection & MITRE ATT&CK

The Grafana dashboard (7 panels: critical alerts, MITRE techniques, top attackers, alerts per host, SSH attempts, critical alert logs, alerts per level) visualizes MITRE ATT&CK techniques associated with security events detected by Wazuh. Loki keeps 14 days of alerts.

**LogQL query used to extract MITRE techniques:**

```logql
sum by (mitre_id) (
  count_over_time(
    {job="wazuh-alerts"} |= `"mitre"`
    | regexp `"mitre":\{"id":\["(?P<mitre_id>T\d+(?:\.\d+)?)"`
    | mitre_id != ""
    [24h]
  )
)
```

## Repository Structure

```text
soc-analyst-lab/
├── .env.example
├── .gitignore
├── README.md
├── alloy/
│   └── config.alloy
├── case-manager/
│   ├── Dockerfile
│   ├── docker-compose.yml
│   ├── requirements.txt
│   ├── run.py
│   ├── app/                        # Flask application (routes, services, templates, static, utils)
│   └── data/                       # SQLite runtime database (ignored in Git)
├── images/
│   ├── grafana-dashboard.png
│   ├── liste-tickets.png
│   ├── shuffle-workflow.png
│   └── ticket-soc.png
├── provisioning/
│   ├── dashboards/
│   │   ├── dashboard.yaml
│   │   └── soc-overview-tahiry.json
│   └── datasources/
│       └── loki.yml
├── soar/
│   └── docker-compose.yml
├── docker-compose.yml
└── loki.yml
```

## Deployment

### Prerequisites

- Docker Engine & Docker Compose, with Swarm mode enabled (for Shuffle).
- Server access and required deployment permissions.
- Host-level components installed on the servers: Suricata, Wazuh, Fail2ban, nftables, the blocking agent and Velociraptor.

### 1. Configure Local Secrets

Create a `.env` file at the repository root (`chmod 600`) with:

| Variable | Purpose |
|---|---|
| `LOKI_VERSION`, `GRAFANA_VERSION`, `ALLOY_VERSION` | Image versions |
| `GF_PASSWORD` | Grafana admin password |
| `WAZUH_GID` | Group allowed to read Wazuh alerts |
| `WAZUH_ENROLL_PWD` | Wazuh agent enrollment password |

AbuseIPDB and OTX API keys are set in the Shuffle Datastore.

### 2. Deploy the Observability Stack

```bash
docker compose up -d
```

### 3. Deploy Shuffle SOAR

First create `soar/.env` (encryption modifier, OpenSearch passwords, paths, ports). This file is not versioned.

```bash
cd soar
docker compose up -d
cd ..
```

### 4. Deploy the Case Manager

The Case Manager joins the `soar_shuffle` and `shuffle_swarm_executions` networks, so Shuffle must be running first.

Create `case-manager/.env` containing `BLOCK_AGENT_TOKEN=<token>` (the blocking agent's token), then:

```bash
cd case-manager
docker compose up -d --build
cd ..
```

## Accessing the Interfaces

Administration interfaces are accessed locally through an SSH tunnel to avoid exposing monitoring services directly to the Internet.

```bash
ssh -L 3000:localhost:3000 \
    -L 3001:localhost:3001 \
    -L 8088:localhost:8088 \
    sysadmin@<VPS_IP>
```

Once the tunnel is established:

| Service | Local Address |
|---|---|
| Grafana | [http://localhost:3000](http://localhost:3000) |
| Shuffle | [http://localhost:3001](http://localhost:3001) |
| Case Manager | [http://localhost:8088](http://localhost:8088) |

Shuffle also listens on the WireGuard IP (`10.10.0.1:3001`, HTTPS `3443`). The Velociraptor GUI is reached through the WireGuard tunnel at `10.10.0.1:8889`.

</details>

<details>
<summary><h2>Français</h2></summary>

## Présentation

Ce laboratoire SOC personnel est un environnement opérationnel déployé sur une infrastructure réelle. Il a été conçu pour apprendre et mettre en pratique les activités d'un analyste SOC : détection, triage des alertes, enrichissement, gestion d'incidents, investigation et réponse.

L'infrastructure repose sur des serveurs VPS (Contabo) exposés à Internet. Le service SSH est accessible depuis l'extérieur pour l'administration à distance, protégé par une authentification par clé SSH et 2FA.

Cette exposition permet de collecter des événements de sécurité réels (scans automatisés, tentatives d'authentification, activité de bots). Les communications inter-serveurs transitent exclusivement par un tunnel privé chiffré WireGuard.

## Architecture de l'infrastructure

L'infrastructure comprend deux serveurs VPS et un poste Windows 11, tous reliés par WireGuard.

| Machine | Nom d'hôte | IP WireGuard | OS |
|---|---|---|---|
| VPS 1 | `tahiry-cloud-edge-hub` | `10.10.0.1` | Debian 13.8 |
| VPS 2 | `tahiry-cloud-app` | `10.10.0.2` | Debian 13.8 |
| Poste Windows | `windows-11-tahiry` (agent Wazuh) · `MyLABS` (hostname) | `10.10.0.8` | Windows 11 Pro |

- **VPS 1 (SOC & Monitoring) :**
  - **IDS :** Suricata 7.0.10 (règles ET Open).
  - **SIEM & Télémétrie :** Wazuh (Manager & Agent, sans Indexer ni Dashboard).
  - **Collecte / Stockage / Visualisation :** Grafana Alloy, Grafana Loki, Grafana (tableaux de bord auto-provisionnés).
  - **SOAR :** Shuffle.
  - **Case Management :** application Python personnalisée (`case-manager` avec Flask + SQLite) intégrée au workflow SOAR.
  - **DFIR :** serveur Velociraptor.
  - **Réponse :** Fail2ban, nftables et un agent de blocage local.
- **VPS 2 (Hébergement) :** serveur dédié au projet [tahiry-cloud-platform](https://github.com/tahiryrlzf/tahiry-cloud-platform), plateforme Cloud hybride orientée DevOps & DevSecOps. Il est supervisé par Suricata, un agent Wazuh et un client Velociraptor, et protégé par Fail2ban et nftables.
- **Poste Windows 11 :** supervisé par Sysmon, un agent Wazuh et un client Velociraptor ; c'est aussi le poste d'administration.

## Choix d'architecture et contraintes

Laboratoire conçu pour fonctionner sur une infrastructure à ressources limitées (RAM/CPU).

- **Wazuh (allégé) :** Manager et Agents sans Dashboard ni Indexer OpenSearch ; les alertes sont traitées par Alloy et Loki.
- **Grafana Loki :** préféré à Elasticsearch (indexation par labels plutôt que plein texte), pour son empreinte mémoire réduite.
- **Grafana Alloy :** collecteur de logs (en remplacement de Promtail), en configuration légère.
- **SQLite + Flask :** Case Manager léger et sur-mesure plutôt qu'une solution de gestion d'incidents plus lourde, intégré au workflow SOAR.
- **Réponse manuelle et automatique :** Fail2ban est le seul blocage automatique ; le blocage nftables est une décision de l'analyste prise depuis le Case Manager.

### Conteneurs et limites mémoire (VPS 1)

| Composant | Image | Limite mémoire | Écoute sur |
|---|---|---|---|
| Loki | `grafana/loki:${LOKI_VERSION}` | 512 Mo | `127.0.0.1:3100` |
| Grafana | `grafana/grafana:${GRAFANA_VERSION}` | 384 Mo | `127.0.0.1:3000` |
| Alloy | `grafana/alloy:${ALLOY_VERSION}` | 256 Mo | `127.0.0.1:12345` (dans le conteneur) |
| Case Manager | `python:3.12-slim` + Flask 3.0.3 | 128 Mo | `127.0.0.1:8088` |

Shuffle utilise son propre OpenSearch 3.2.0 (`127.0.0.1:9200`), distinct de Wazuh, et ses applications tournent en services Docker Swarm.

## Architecture du flux de données

```text
[Suricata VPS1/VPS2]   [Sysmon Windows 11]   [Logs SSH]
        |                      |                  |
        | eve.json             | agent Wazuh      |
        +----------------------+------------------+
                               v
                       [Wazuh Manager]
                               |
              +----------------+-----------------+
              | alerts.json                      | Webhook
              v                                  v
        [Grafana Alloy]                    [Shuffle SOAR]
              |                                  |
              v                                  +---> [Shuffle Tools] (Extraction Regex de l'IP)
           [Loki]                                |
              |                                  +---> [HTTP] (Enrichissement : AbuseIPDB, secours OTX)
              v                                  |
 [Grafana SOC Dashboard]                         +---> [HTTP] (POST vers le Case Manager)
                                                 v
[Fail2ban] --webhook--> [Shuffle] -->  [Flask + SQLite Case Manager]
                                                 |
                      analyste : statut « Blocage pare-feu (permanent) »
                                                 v
                      [Agent de blocage] --> nftables VPS1 + VPS2
```

## Détection

### Suricata (VPS 1 et VPS 2)

- Debian 13, Suricata 7.0.10, capture `af-packet` sur `eth0`, alertes écrites dans `eve.json`.
- Règles ET Open mises à jour avec `suricata-update` (53 722 règles chargées).
- `HOME_NET: [192.168.0.0/16,10.0.0.0/8,172.16.0.0/12,<IP publique du serveur>/32]` (couvre le tunnel WireGuard et le serveur lui-même).

### Wazuh

Le Manager (VPS 1) et l'agent du VPS 2 lisent le fichier `eve.json` de Suricata ; l'agent Windows envoie les événements Sysmon. Le Manager transmet les alertes à Shuffle par une intégration webhook réglée au **niveau 8** : seules les alertes de niveau 8 et plus créent des tickets. Règles personnalisées (`local_rules.xml`) :

| Règle | Niveau | Rôle |
|---|---|---|
| 100300 | 12 | Alerte Suricata de sévérité 1 |
| 100301 | 8 | Alerte Suricata de sévérité 2 |
| 100302 | 5 | Alerte Suricata de sévérité 3 |
| 100100 | 15 | Connexion SSH réussie après force brute (MITRE T1110, T1078) |
| 100001 | 5 | Échec d'authentification SSH de test |

### Sysmon (Windows 11)

Sysmon enregistre la création de processus, les connexions réseau, les chargements d'images, l'activité fichiers et registre, et les requêtes DNS. L'agent Wazuh envoie le canal `Microsoft-Windows-Sysmon/Operational` au Manager. Les champs Sysmon (`image`, `targetFilename`, `parentImage`, `user`, `commandLine`, `hashes`) sont transmis jusqu'à l'extrait brut du ticket.

## Investigation (Velociraptor)

Le serveur Velociraptor **v0.77.4** tourne sur le VPS 1 et n'écoute que sur l'IP WireGuard. Trois clients sont connectés :

| Hôte (Velociraptor) | Nom de l'agent Wazuh | Client ID | OS |
|---|---|---|---|
| `tahiry-cloud-app` | `tahiry-cloud-app` | `C.2feecc2309595fa3` | Debian 13.8 |
| `tahiry-cloud-edge-hub` | `tahiry-cloud-edge-hub` | `C.7d59a81dd848b8e2` | Debian 13.8 |
| `MyLABS` | `windows-11-tahiry` | `C.ed9dd7af72095ae9` | Windows 11 Pro |

Le client Windows est installé depuis un MSI généré avec `Server.Utils.CreateMSI`. Il permet des collectes à la demande comme `Windows.Forensics.Prefetch`, `Windows.NTFS.MFT` ou `Windows.System.Processes`.

## Workflow de réponse à incident (SOAR)

L'environnement automatise le traitement des alertes avec deux workflows Shuffle.

### Wazuh Alert Triage & Enrichment

1. **Détection (Wazuh) :** Wazuh détecte une activité suspecte (alertes Suricata, événements Sysmon, échecs SSH répétés) et envoie l'alerte au Webhook de Shuffle.
2. **Extraction (Shuffle Tools) :** une Regex extrait l'adresse IPv4 depuis les champs de l'alerte.
3. **Branchement :** si une IP est trouvée, elle est enrichie ; sinon (alertes système comme les événements Sysmon), le ticket est créé directement.
4. **Enrichissement (HTTP GET) :** AbuseIPDB fournit le score d'abus, le nombre de signalements, le pays et le FAI. Si AbuseIPDB ne répond pas, AlienVault OTX est interrogé (nombre de pulses). Les clés API sont stockées dans le Datastore Shuffle.
5. **Gestion des incidents (HTTP POST) :** le résultat est envoyé au Case Manager (`http://case-manager:5000/incidents`) pour créer un ticket d'investigation.

### Fail2ban-CaseSync

Un webhook reçoit chaque ban/unban Fail2ban et le transmet au Case Manager (`/containment/event`) avec l'IP, l'outil, l'action, le serveur et la durée du ban.

## Case Manager

L'application Python (`case-manager`) est un outil de ticketing d'incidents léger, développé pour ce lab (Flask + SQLite, Docker, accessible uniquement en local) :

- **Déduplication :** regroupe les alertes similaires (même IP et règle) dans une fenêtre d'une heure, avec compteur d'occurrences (les alertes système sont aussi regroupées par agent).
- **Réputation :** AbuseIPDB en priorité, AlienVault OTX en secours ; IP locales et alertes système traitées à part.
- **Sévérité :** combine le niveau Wazuh (≥ 12 critique, ≥ 8 haute, ≥ 5 moyenne) et un score calculé (réputation, occurrences, compte privilégié ciblé, connexion réussie) ; une allowlist CIDR marque les IP de confiance.
- **Qualification :** Sévérité, TLP, PAP, assignation, notes et verdict de clôture.
- **Tâches d'investigation :** tâches par défaut (ex. « Vérifier la réputation de l'IP ») et personnalisées.
- **Confinement :** statuts manuels (blocage pare-feu temporaire/permanent, confinement EDR/Defender/AppLocker, isolation réseau, compte désactivé, processus terminé…) et affichage des bans Fail2ban automatiques.
- **Timeline :** historique complet des actions sur le ticket.
- **Statistiques (Chart.js) :** MTTR, ratio ouverts/clôturés, créés vs clôturés sur 14 jours, répartition par sévérité, top agents Wazuh, IP sources et comptes ciblés.
- **Interface :** dashboard paginé (50 tickets par page), fiche détail, gestion de l'allowlist, export CSV.
- **API HTTP :** `POST /incidents`, `GET /incidents`, `POST /containment/event`.
- **Organisation du code :** `routes/` (web et API), `services/` (allowlist, confinement, sévérité, parsing, métriques), `database.py`.

## Réponse : Fail2ban et nftables

### Fail2ban (automatique)

Actif sur les deux VPS : jail SSH (8 échecs en 600 s, ban de 72 h) et action personnalisée `shuffle-notify` qui signale chaque ban à Shuffle.

### nftables (manuel)

Lorsque l'analyste passe un ticket au statut **« Blocage pare-feu (permanent) »**, le Case Manager appelle un agent de blocage local qui met à jour les sets nftables des deux serveurs.

```text
Case Manager -- POST /block, /unblock + jeton Bearer --> Agent (172.25.0.1:9099)
                                                          |-> nftables local (VPS 1)
                                                          '-> SSH via WireGuard (clé restreinte) -> soc-nft.py (VPS 2) -> nftables
```

- **Pare-feu :** table `inet soc_firewall` avec sets `blocked_ipv4` / `blocked_ipv6` (avec timeout) et chaîne `prerouting` en priorité `raw` : le blocage s'applique avant UFW et Docker, y compris sur les ports publiés. Le trafic WireGuard (`wg0`, UDP 51820) est toujours accepté.
- **Agent :** service systemd à l'écoute de la seule passerelle Docker, authentification par jeton Bearer, endpoints `/health`, `/block`, `/unblock`, persistance des blocages dans `/var/lib/soc-firewall/blocked.json` (ré-appliqués toutes les 300 s).
- **Garde-fous :** IP privées, les deux VPS, le réseau WireGuard et l'allowlist sont refusés (agent et `soc-nft.py`) ; clé SSH restreinte (`restrict`, `from=`, `command=`) n'autorisant que `add`, `del`, `get` ; `nft` exécuté sans shell.

## Captures d'écran

**1. Dashboard SOC (Grafana)**
![SOC Dashboard](images/grafana-dashboard.png)

**2. Workflow SOAR (Shuffle)**
![Shuffle Workflow](images/shuffle-workflow.png)

**3. Détails d'un ticket SOC (Case Manager)**
![Vue d'un ticket SOC](images/ticket-soc.png)

**4. Liste des tickets d'investigation**
![Liste des tickets](images/liste-tickets.png)

**5. Postes connectés (Velociraptor)**
![Clients connectés Velociraptor](images/velociraptor-clients.png)

## Détection & MITRE ATT&CK

Le dashboard Grafana (7 panneaux : alertes critiques, techniques MITRE, top attaquants, alertes par machine, tentatives SSH, logs d'alertes critiques, alertes par niveau) visualise les techniques MITRE ATT&CK associées aux événements détectés par Wazuh. Loki conserve 14 jours d'alertes.

**Requête LogQL utilisée pour extraire les techniques MITRE :**

```logql
sum by (mitre_id) (
  count_over_time(
    {job="wazuh-alerts"} |= `"mitre"`
    | regexp `"mitre":\{"id":\["(?P<mitre_id>T\d+(?:\.\d+)?)"`
    | mitre_id != ""
    [24h]
  )
)
```

## Structure du dépôt

```text
soc-analyst-lab/
├── .env.example
├── .gitignore
├── README.md
├── alloy/
│   └── config.alloy
├── case-manager/
│   ├── Dockerfile
│   ├── docker-compose.yml
│   ├── requirements.txt
│   ├── run.py
│   ├── app/                        # Application Flask (routes, services, templates, static, utils)
│   └── data/                       # Base SQLite (ignorée dans Git)
├── images/
│   ├── grafana-dashboard.png
│   ├── liste-tickets.png
│   ├── shuffle-workflow.png
│   └── ticket-soc.png
├── provisioning/
│   ├── dashboards/
│   │   ├── dashboard.yaml
│   │   └── soc-overview-tahiry.json
│   └── datasources/
│       └── loki.yml
├── soar/
│   └── docker-compose.yml
├── docker-compose.yml
└── loki.yml
```

## Déploiement

### Prérequis

- Docker Engine & Docker Compose, avec le mode Swarm activé (pour Shuffle).
- Accès aux serveurs et droits nécessaires.
- Composants installés directement sur les serveurs : Suricata, Wazuh, Fail2ban, nftables, agent de blocage et Velociraptor.

### 1. Configuration des secrets locaux

Créer un fichier `.env` à la racine du dépôt (`chmod 600`) avec :

| Variable | Rôle |
|---|---|
| `LOKI_VERSION`, `GRAFANA_VERSION`, `ALLOY_VERSION` | Versions des images |
| `GF_PASSWORD` | Mot de passe administrateur Grafana |
| `WAZUH_GID` | Groupe autorisé à lire les alertes Wazuh |
| `WAZUH_ENROLL_PWD` | Mot de passe d'enrôlement des agents Wazuh |

Les clés API AbuseIPDB et OTX se configurent dans le Datastore Shuffle.

### 2. Déploiement de la stack d'observabilité

```bash
docker compose up -d
```

### 3. Déploiement de Shuffle SOAR

Créer d'abord `soar/.env` (clé de chiffrement, mots de passe OpenSearch, chemins, ports). Ce fichier n'est pas versionné.

```bash
cd soar
docker compose up -d
cd ..
```

### 4. Déploiement du Case Manager

Le Case Manager rejoint les réseaux `soar_shuffle` et `shuffle_swarm_executions` : Shuffle doit donc être démarré avant.

Créer `case-manager/.env` contenant `BLOCK_AGENT_TOKEN=<token>` (jeton de l'agent de blocage), puis :

```bash
cd case-manager
docker compose up -d --build
cd ..
```

## Accès aux interfaces

Les interfaces d'administration sont accessibles localement via un tunnel SSH afin de ne pas exposer directement les services de supervision sur Internet.

```bash
ssh -L 3000:localhost:3000 \
    -L 3001:localhost:3001 \
    -L 8088:localhost:8088 \
    sysadmin@<VPS_IP>
```

Une fois le tunnel établi :

| Service | Adresse locale |
|---|---|
| Grafana | [http://localhost:3000](http://localhost:3000) |
| Shuffle | [http://localhost:3001](http://localhost:3001) |
| Case Manager | [http://localhost:8088](http://localhost:8088) |

Shuffle écoute aussi sur l'IP WireGuard (`10.10.0.1:3001`, HTTPS `3443`). La GUI Velociraptor est accessible via le tunnel WireGuard sur `10.10.0.1:8889`.

</details>

---

**Project Focus:** SOC Monitoring · SIEM · IDS · Log Management · Threat Intelligence · SOAR · Incident Response · DFIR · MITRE ATT&CK
