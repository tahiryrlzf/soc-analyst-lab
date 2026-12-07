# SOC Analyst Lab

**Technologies:** Wazuh | Grafana Alloy | Grafana Loki | Grafana | Shuffle SOAR | Flask | SQLite | MITRE ATT&CK

> 🌐 **Language / Langue :** click a language below to expand it · cliquez sur une langue ci-dessous pour la déplier.

---

<details open>
<summary><h2>🇬🇧 English</h2></summary>

## Overview

This personal SOC lab is an operational environment deployed on real infrastructure. It is designed for learning and practicing Security Operations Center (SOC) analyst activities.

The infrastructure relies on VPS servers (Contabo) exposed to the Internet. The SSH service is accessible externally to allow remote server administration. Access is protected by SSH key-based authentication combined with two-factor authentication (2FA).

This exposure makes it possible to collect real security events, including automated scans, authentication attempts, and suspicious bot activity. These events provide data for SOC investigations and threat analysis.

Inter-server communications required for the infrastructure to operate transit exclusively through an encrypted private WireGuard tunnel.

## Infrastructure Architecture

The infrastructure consists of two securely interconnected VPS servers.

- **VPS 1 (SOC & Security Monitoring):** server hosting the monitoring and incident response stack:
  - **SIEM & Telemetry:** Wazuh (Manager & Agent, without Indexer or Dashboard).
  - **Log Collection:** Grafana Alloy.
  - **Log Storage and Centralization:** Grafana Loki.
  - **Visualization:** Grafana (auto-provisioned dashboards).
  - **SOAR:** Shuffle.
  - **Case Management:** Custom Python application (`case-manager` using Flask + SQLite).

- **VPS 2 (Hosting):** server dedicated to the [tahiry-cloud-platform](https://github.com/tahiryrlzf/tahiry-cloud-platform) project, a hybrid Cloud platform focused on DevOps & DevSecOps.

## Architecture Choices & Constraints

This lab was designed with one major constraint: operating on infrastructure with limited resources (RAM/CPU).

Each component was selected for its efficiency and relatively low resource footprint.

- **Wazuh (Lightweight Architecture):** Wazuh Manager and Agent are deployed without the Dashboard or OpenSearch Indexer. This architecture avoids the additional resource consumption associated with these components. Alerts are processed directly by Grafana Alloy and Loki.

- **Grafana Loki:** selected over Elasticsearch for its indexing strategy. Loki primarily indexes labels associated with log streams rather than the full log content, helping reduce resource requirements depending on configuration and data volume.

- **Grafana Alloy:** used as the log collector, replacing Promtail, with a configuration adapted to the available resources.

- **SQLite + Flask:** selected to build a lightweight Case Manager instead of deploying a heavier incident management solution. This approach provides a customized ticketing system integrated into the SOAR workflow.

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
          | Webhook (Level >= 10)
          v
     [Shuffle SOAR]
          |
          | Threat Intelligence
          v
        [ip-api]
          |
          v
[Flask + SQLite Case Manager]
```

## Incident Response Workflow (SOAR)

The environment automates part of the security alert handling process.

1. **Detection (Wazuh)**

   Wazuh identifies suspicious activities based on collected events, including repeated SSH authentication attempts and failed logins.

2. **Automation (Shuffle SOAR)**

   Shuffle receives alerts through a webhook, extracts observables (source IP address, geolocation, Internet Service Provider), and applies the qualification rules defined in the workflow (Severity, TLP, PAP).

3. **Enrichment (Threat Intelligence)**

   Source IP information is enriched using the ip-api service to provide additional context for investigations.

4. **Incident Management (Case Manager)**

   The Python application automatically creates an investigation ticket containing:

   - The raw alert payload.
   - Event-related information.
   - Investigation tasks to be performed.
   - Action history and incident timeline.

## Screenshots

**SOC Ticket Details**

![SOC Ticket View](images/ticket-soc.png)

**Investigation Ticket List**

![Ticket List](images/liste-tickets.png)

## Detection & MITRE ATT&CK

### MITRE ATT&CK Coverage Dashboard

This dashboard, provisioned through `provisioning/dashboards/dashboard.yaml` and `soc-overview-tahiry.json`, provides a visualization of MITRE ATT&CK techniques associated with security events detected by Wazuh.

Its purpose is to facilitate event analysis, identify potentially used techniques, and improve visibility into suspicious activities observed across the infrastructure.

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

This query counts occurrences of MITRE identifiers found in Wazuh alerts over a 24-hour period.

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
├── docs/
│   ├── INCIDENT_REPORT_01.md
│   └── TROUBLESHOOTING.md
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

- Docker Engine.
- Docker Compose.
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

**Example:**

```bash
ssh -L 3000:localhost:3000 \
    -L 3001:localhost:3001 \
    -L 5050:localhost:5050 \
    sysadmin@<VPS_IP>
```

Once the tunnel is established:

| Service | Local Address |
|---|---|
| Grafana | [http://localhost:3000](http://localhost:3000) |
| Shuffle | [http://localhost:3001](http://localhost:3001) |
| Case Manager | [http://localhost:5050](http://localhost:5050) |

</details>

<details>
<summary><h2>🇫🇷 Français</h2></summary>

## Présentation

Ce laboratoire SOC personnel est un environnement opérationnel déployé sur une infrastructure réelle. Il a été conçu pour apprendre et mettre en pratique les activités d'un analyste SOC (Security Operations Center).

L'infrastructure repose sur des serveurs VPS (Contabo) exposés à Internet. Pour administrer ces serveurs à distance, le service SSH est accessible depuis l'extérieur. Son accès est protégé par une authentification par clé SSH associée à une authentification à deux facteurs (2FA).

Cette exposition permet de collecter des événements de sécurité réels, notamment des scans automatisés, des tentatives d'authentification et des activités suspectes de bots. Ces événements constituent une source de données pour les investigations SOC et l'analyse des menaces.

Les communications inter-serveurs nécessaires au fonctionnement de l'infrastructure transitent exclusivement par un tunnel privé chiffré WireGuard.

## Architecture de l'infrastructure

L'infrastructure repose sur deux serveurs VPS interconnectés de manière sécurisée.

- **VPS 1 (SOC & Security Monitoring)** : serveur hébergeant la stack de supervision et de réponse aux incidents :
  - **SIEM & Télémétrie :** Wazuh (Manager & Agent, sans Indexer ni Dashboard).
  - **Collecte des logs :** Grafana Alloy.
  - **Stockage et centralisation :** Grafana Loki.
  - **Visualisation :** Grafana (tableaux de bord auto-provisionnés).
  - **SOAR :** Shuffle.
  - **Case Management :** application Python personnalisée (`case-manager` avec Flask + SQLite).

- **VPS 2 (Hébergement)** : serveur dédié au projet [tahiry-cloud-platform](https://github.com/tahiryrlzf/tahiry-cloud-platform), une plateforme Cloud hybride orientée DevOps & DevSecOps.

## Choix d'architecture et contraintes

Ce laboratoire a été conçu avec une contrainte majeure : fonctionner sur une infrastructure à ressources limitées (RAM/CPU).

Chaque composant a été sélectionné pour son efficacité et son empreinte relativement faible en ressources.

- **Wazuh (Architecture allégée)** : déploiement de Wazuh Manager et Agent uniquement, sans le Dashboard ni l'Indexer OpenSearch. Cette architecture évite la consommation supplémentaire de ressources liée à ces composants. Les alertes sont directement exploitées par Grafana Alloy et Loki.

- **Grafana Loki** : préféré à Elasticsearch pour sa stratégie d'indexation. Loki indexe principalement les labels associés aux flux de logs plutôt que leur contenu intégral, ce qui permet de limiter les besoins en ressources selon la configuration et le volume de données.

- **Grafana Alloy** : utilisé comme collecteur de logs en remplacement de Promtail, avec une configuration adaptée aux ressources disponibles.

- **SQLite + Flask** : utilisés pour développer un Case Manager léger, plutôt que de déployer une solution de gestion d'incidents plus lourde. Cette approche permet de conserver un système de ticketing personnalisé et intégré au workflow SOAR.

## Architecture du flux de données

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
          | Webhook (Level >= 10)
          v
     [Shuffle SOAR]
          |
          | Threat Intelligence
          v
        [ip-api]
          |
          v
[Flask + SQLite Case Manager]
```

## Workflow de réponse à incident (SOAR)

L'environnement automatise une partie du traitement des alertes de sécurité.

1. **Détection (Wazuh)**

   Wazuh identifie les activités suspectes à partir des événements collectés, notamment les tentatives répétées d'authentification SSH et les échecs de connexion.

2. **Automatisation (Shuffle SOAR)**

   Shuffle reçoit les alertes via un webhook, extrait les observables (adresse IP source, géolocalisation, fournisseur d'accès Internet) et applique les règles de qualification définies dans le workflow (sévérité, TLP, PAP).

3. **Enrichissement (Threat Intelligence)**

   Les informations relatives à l'adresse IP source sont enrichies à l'aide du service ip-api afin de fournir des éléments de contexte supplémentaires pour l'investigation.

4. **Gestion des incidents (Case Manager)**

   L'application Python crée automatiquement un ticket d'investigation contenant :

   - Le payload brut de l'alerte.
   - Les informations relatives à l'événement.
   - Les tâches d'investigation à réaliser.
   - L'historique des actions et la timeline de l'incident.

## Captures d'écran

**Vue détaillée d'un ticket SOC**

![Vue d'un ticket SOC](images/ticket-soc.png)

**Liste des tickets d'investigation**

![Liste des tickets](images/liste-tickets.png)

## Détection & MITRE ATT&CK

### Dashboard MITRE ATT&CK Coverage

Ce tableau de bord, provisionné via `provisioning/dashboards/dashboard.yaml` et `soc-overview-tahiry.json`, permet de visualiser les techniques MITRE ATT&CK associées aux événements de sécurité détectés par Wazuh.

L'objectif est de faciliter l'analyse des événements, d'identifier les techniques potentiellement utilisées et de disposer d'une meilleure visibilité sur les activités suspectes observées dans l'infrastructure.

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

Cette requête permet de compter les occurrences des identifiants MITRE présents dans les alertes Wazuh sur une période de 24 heures.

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
├── docs/
│   ├── INCIDENT_REPORT_01.md
│   └── TROUBLESHOOTING.md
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

- Docker Engine.
- Docker Compose.
- Accès aux serveurs et droits nécessaires au déploiement.
- Configuration réseau adaptée à l'architecture.

### 1. Configuration des secrets locaux

```bash
cp .env.example .env
```

Éditer le fichier `.env` et définir les mots de passe, clés API et autres paramètres nécessaires.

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

**Exemple :**

```bash
ssh -L 3000:localhost:3000 \
    -L 3001:localhost:3001 \
    -L 5050:localhost:5050 \
    sysadmin@<VPS_IP>
```

Une fois le tunnel établi :

| Service | Adresse locale |
|---|---|
| Grafana | [http://localhost:3000](http://localhost:3000) |
| Shuffle | [http://localhost:3001](http://localhost:3001) |
| Case Manager | [http://localhost:5050](http://localhost:5050) |

</details>

---

**Project Focus:** SOC Monitoring · SIEM · Log Management · Threat Intelligence · SOAR · Incident Response · MITRE ATT&CK · Blue Team
