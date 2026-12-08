# SOC Analyst Lab

**Technologies:** Wazuh | Grafana Alloy | Grafana Loki | Grafana | Shuffle SOAR | Flask | SQLite | MITRE ATT&CK

> 🎓 **Personal learning project** · Projet personnel d'apprentissage
>
> 🌐 **Language / Langue :** click a language below to expand it · cliquez sur une langue ci-dessous pour la déplier.

---

<details open>
<summary><h2>🇬🇧 English</h2></summary>

## Overview

This personal SOC lab is an operational environment deployed on real infrastructure. It is designed for learning and practicing Security Operations Center (SOC) analyst activities, with a focus on alert triage, enrichment, and incident handling.

The infrastructure relies on VPS servers (Contabo) exposed to the Internet. The SSH service is accessible externally to allow remote server administration. Access is protected by SSH key-based authentication combined with two-factor authentication (2FA).

This exposure makes it possible to collect real security events, including automated scans, authentication attempts, and suspicious bot activity. These events provide data for SOC investigations and threat analysis. Inter-server communications required for the infrastructure to operate transit exclusively through an encrypted private WireGuard tunnel.

## Infrastructure Architecture

The infrastructure consists of two securely interconnected VPS servers.

- **VPS 1 (SOC & Security Monitoring):** server hosting the monitoring and incident response stack:
  - **SIEM & Telemetry:** Wazuh (Manager & Agent, without Indexer or Dashboard).
  - **Log Collection:** Grafana Alloy.
  - **Log Storage and Centralization:** Grafana Loki.
  - **Visualization:** Grafana (auto-provisioned dashboards).
  - **SOAR:** Shuffle.
  - **Case Management:** Custom Python application (`case-manager` using Flask + SQLite) integrated into the SOAR workflow.

- **VPS 2 (Hosting):** server dedicated to the [tahiry-cloud-platform](https://github.com/tahiryrlzf/tahiry-cloud-platform) project, a hybrid Cloud platform focused on DevOps & DevSecOps.

## Architecture Choices & Constraints

This lab was designed with one major constraint: operating on infrastructure with limited resources (RAM/CPU). Each component was selected for its efficiency and relatively low resource footprint.

- **Wazuh (Lightweight Architecture):** Wazuh Manager and Agent are deployed without the Dashboard or OpenSearch Indexer to avoid additional resource consumption. Alerts are processed directly by Grafana Alloy and Loki.
- **Grafana Loki:** selected over Elasticsearch for its indexing strategy (labels rather than full-text), reducing resource requirements.
- **Grafana Alloy:** used as the log collector (replacing Promtail) with a lightweight configuration.
- **SQLite + Flask:** used to build a custom, lightweight Case Manager instead of deploying a heavier incident management solution. This provides a tailored ticketing system integrated directly into the SOAR workflow.

## Data Flow Architecture

```text
[Wazuh Manager / Agent]
          |
          | alerts.json
          v
    [Grafana Alloy]
          |
          v
        [Loki]
          |
          v
 [Grafana SOC Dashboard]


    [Wazuh Manager]
          |
          | Webhook (Level >= 5)
          v
     [Shuffle SOAR]
          |
          +---> [Shuffle Tools] (Regex Extract IP)
          |
          +---> [Condition] (Check if IP found)
          |
          +---> [HTTP 1] (Enrichment: ip-api.com)
          |
          +---> [HTTP 2] (POST to Case Manager)
          |
          v
[Flask + SQLite Case Manager]
```

## Incident Response Workflow (SOAR)

The environment automates the security alert handling process. The Shuffle workflow (`Wazuh-Auto-Triage`) executes the following steps:

1. **Detection & Trigger (Wazuh):** Wazuh detects suspicious activity (e.g., repeated SSH authentication failures) and sends a JSON payload to the Shuffle Webhook.
2. **Extraction (Shuffle Tools):** A Regex block (`([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})`) extracts the attacker's IP address from the raw log text (`$exec.text`).
3. **Validation (Condition):** A Condition block verifies if an IP was successfully found (`$shuffle_tools_1.found == true`). If no IP is present (e.g., system anomalies, rootcheck alerts), the workflow stops cleanly.
4. **Enrichment (HTTP GET):** The workflow queries the Threat Intelligence API `ip-api.com` to retrieve geolocation and ISP information for the extracted IP.
5. **Incident Management (HTTP POST):** A final HTTP block sends a formatted JSON payload to the custom Case Manager (`http://case-manager:5000/incidents`), automatically opening an investigation ticket with severity, TLP, PAP, and enriched observables.

## Custom Case Manager

The Python application (`case-manager`) is a lightweight incident ticketing tool built for this lab.
- **Deduplication:** Alerts with the same IP and rule within a 1-hour window are grouped into a single ticket (incrementing an occurrence counter).
- **Investigation Tasks:** Automatically generates default tasks (e.g., "Check IP reputation", "Correlate Wazuh logs").
- **Qualification:** Allows analysts to set Severity, TLP (Traffic Light Protocol), and PAP (Permissible Actions Protocol).
- **Timeline & Audit:** Logs every action taken on the ticket (creation, updates, task completion, closure).

## Screenshots

**1. SOC Dashboard (Grafana)**
*Top 5 attacking IPs, alerts per host, SSH attempts over time, and critical Wazuh alerts enriched with MITRE ATT&CK fields.*
![SOC Dashboard](images/grafana-dashboard.png)

**2. SOAR Workflow (Shuffle)**
*Webhook -> Regex -> Condition -> Enrichment -> Ticketing.*
![Shuffle Workflow](images/shuffle-workflow.png)

**3. SOC Ticket Details (Case Manager)**
*Qualification, IOC enrichment, and investigation tasks.*
![SOC Ticket View](images/ticket-soc.png)

**4. Investigation Ticket List**
![Ticket List](images/liste-tickets.png)

## Detection & MITRE ATT&CK

The Grafana dashboard visualizes MITRE ATT&CK techniques associated with security events detected by Wazuh.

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
│   ├── app.py
│   ├── docker-compose.yml
│   ├── requirements.txt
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

- Docker Engine & Docker Compose.
- Server access and required deployment permissions.
- Network configuration adapted to the infrastructure architecture.

### 1. Configure Local Secrets

```bash
cp .env.example .env
```

Edit the `.env` file and define the required passwords, API keys, and other configuration parameters.

### 2. Deploy the Observability Stack

```bash
docker compose up -d
```

### 3. Deploy the Case Manager

```bash
cd case-manager
docker compose up -d --build
cd ..
```

### 4. Deploy Shuffle SOAR

```bash
cd soar
docker compose up -d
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

</details>

<details>
<summary><h2>🇫🇷 Français</h2></summary>

## Présentation

Ce laboratoire SOC personnel est un environnement opérationnel déployé sur une infrastructure réelle. Il a été conçu pour apprendre et mettre en pratique les activités d'un analyste SOC, en particulier le triage des alertes, l'enrichissement et la gestion d'incidents.

L'infrastructure repose sur des serveurs VPS exposés à Internet. Le service SSH est accessible depuis l'extérieur pour l'administration à distance, protégé par une authentification par clé SSH et 2FA.

Cette exposition permet de collecter des événements de sécurité réels (scans automatisés, tentatives d'authentification). Les communications inter-serveurs transitent exclusivement par un tunnel privé chiffré WireGuard.

## Architecture de l'infrastructure

- **VPS 1 (SOC & Monitoring) :**
  - **SIEM & Télémétrie :** Wazuh (Manager & Agent, sans Indexer).
  - **Collecte des logs :** Grafana Alloy.
  - **Stockage :** Grafana Loki.
  - **Visualisation :** Grafana (tableaux de bord auto-provisionnés).
  - **SOAR :** Shuffle.
  - **Case Management :** application Python personnalisée (`case-manager` avec Flask + SQLite).
- **VPS 2 (Hébergement) :** serveur dédié au projet [tahiry-cloud-platform](https://github.com/tahiryrlzf/tahiry-cloud-platform).

## Choix d'architecture et contraintes

Laboratoire conçu pour fonctionner sur une infrastructure à ressources limitées (RAM/CPU).

- **Wazuh (allégé) :** pas de Dashboard ni d'Indexer OpenSearch.
- **Grafana Loki :** préféré à Elasticsearch pour son empreinte mémoire.
- **SQLite + Flask :** Case Manager léger et sur-mesure, intégré au workflow SOAR.

## Architecture du flux de données

```text
[Wazuh Manager / Agent]
          |
          | alerts.json
          v
    [Grafana Alloy] -> [Loki] -> [Grafana SOC Dashboard]


    [Wazuh Manager]
          |
          | Webhook (Level >= 5)
          v
     [Shuffle SOAR]
          |
          +---> [Shuffle Tools] (Extraction Regex de l'IP)
          |
          +---> [Condition] (Vérification de la présence de l'IP)
          |
          +---> [HTTP 1] (Enrichissement : ip-api.com)
          |
          +---> [HTTP 2] (POST vers le Case Manager)
          |
          v
[Flask + SQLite Case Manager]
```

## Workflow de réponse à incident (SOAR)

Le workflow Shuffle (`Wazuh-Auto-Triage`) exécute les étapes suivantes :

1. **Détection (Wazuh) :** Wazuh envoie l'alerte au Webhook de Shuffle.
2. **Extraction (Shuffle Tools) :** Une Regex extrait l'adresse IP de l'attaquant depuis le texte brut (`$exec.text`).
3. **Validation (Condition) :** Une condition vérifie si une IP a été trouvée (`$shuffle_tools_1.found == true`). Si aucune IP n'est présente, le workflow s'arrête.
4. **Enrichissement (HTTP GET) :** Appel à l'API `ip-api.com` pour obtenir la géolocalisation et le FAI.
5. **Gestion des incidents (HTTP POST) :** Un bloc HTTP envoie un payload JSON au Case Manager (`http://case-manager:5000/incidents`) pour créer un ticket d'investigation.

## Case Manager

L'application Python (`case-manager`) est un outil de ticketing d'incidents léger, développé pour ce lab :

- **Déduplication :** Regroupe les alertes similaires (même IP/règle) dans une fenêtre d'une heure (compteur d'occurrences).
- **Tâches d'investigation :** Génère des tâches par défaut (ex: "Vérifier la réputation de l'IP").
- **Qualification :** Permet de définir la Sévérité, le TLP et le PAP.
- **Timeline :** Historique complet des actions sur le ticket.

## Captures d'écran

**1. Dashboard SOC (Grafana)**
![SOC Dashboard](images/grafana-dashboard.png)

**2. Workflow SOAR (Shuffle)**
![Shuffle Workflow](images/shuffle-workflow.png)

**3. Détails d'un ticket SOC (Case Manager)**
![Vue d'un ticket SOC](images/ticket-soc.png)

**4. Liste des tickets d'investigation**
![Liste des tickets](images/liste-tickets.png)

## Détection & MITRE ATT&CK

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
│   ├── app.py
│   ├── docker-compose.yml
│   ├── requirements.txt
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

- Docker Engine & Docker Compose.
- Accès aux serveurs et droits nécessaires.

### 1. Configuration des secrets locaux

```bash
cp .env.example .env
```

Éditer le fichier `.env` et définir les mots de passe, clés API et autres paramètres.

### 2. Déploiement de la stack d'observabilité

```bash
docker compose up -d
```

### 3. Déploiement du Case Manager

```bash
cd case-manager
docker compose up -d --build
cd ..
```

### 4. Déploiement de Shuffle SOAR

```bash
cd soar
docker compose up -d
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

</details>

---

**Project Focus:** SOC Monitoring · SIEM · Log Management · Threat Intelligence · SOAR · Incident Response · MITRE ATT&CK · Blue Team
