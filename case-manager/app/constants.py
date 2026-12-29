import re

SEV_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
PRIVILEGED_USERS = {"root", "admin", "administrator", "administrateur", "superuser"}
MAX_LOGS_PER_INCIDENT = 500
UNKNOWN_AGENT = "Inconnu"

PERMANENT_STATUS = "Blocage pare-feu (permanent)"

# Fail2ban est RETIRÉ de cette liste car il est géré automatiquement
# On garde et ajoute les statuts manuels (Linux + Windows/Sysmon + autres)
CONTAINMENT_STATUSES = [
    "Aucun",
    "En cours d'analyse",
    "Blocage pare-feu (temporaire)",
    "Blocage pare-feu (permanent)",
    "Confiné (EDR / Antivirus)",
    "Confiné (Windows Defender)",
    "Confiné (AppLocker / GPO)",
    "Isolé du réseau",
    "Hôte éteint / suspendu",
    "Compte désactivé",
    "Processus terminé",
    "Bloqué par proxy / DNS",
    "Relâché / Faux positif",
]

# Expressions régulières pour le nettoyage Shuffle et l'extraction d'IP
SHUFFLE_VAR_RE = re.compile(r"\$(?:exec|[A-Za-z_]+_\d+)(?:\.[\w#\-]+)+")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

# Expressions régulières pour l'extraction des preuves depuis les logs SSH
USER_PATTERNS = [
    re.compile(r"invalid user\s+(\S+)", re.I),
    re.compile(r"(?:failed|accepted)\s+\S+\s+for\s+(?:invalid user\s+)?(\S+)\s+from", re.I),
    re.compile(r"exceeded for\s+(?:invalid user\s+)?(\S+)\s+from", re.I),
    re.compile(r"\buser=(\S+)", re.I),
]
PORT_RE = re.compile(r"\bport\s+(\d{1,5})\b", re.I)
SUCCESS_RE = re.compile(r"\baccepted\s+\S+\s+for\b", re.I)
FAILURE_TYPES = [
    (re.compile(r"maximum authentication attempts exceeded", re.I), "Nombre maximal de tentatives dépassé"),
    (re.compile(r"invalid user", re.I), "Utilisateur inexistant"),
    (re.compile(r"failed password", re.I), "Mot de passe incorrect"),
    (re.compile(r"authentication failure", re.I), "Échec d'authentification (PAM)"),
]
