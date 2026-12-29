import os

DB_PATH = "/app/data/incidents.db"

AGENT_URL = os.environ.get("BLOCK_AGENT_URL", "http://172.25.0.1:9099")
AGENT_TOKEN = os.environ.get("BLOCK_AGENT_TOKEN", "")
