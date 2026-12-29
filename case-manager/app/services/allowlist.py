import ipaddress

from app.utils.common import now_utc


def is_allowlisted(conn, ip_text: str) -> bool:
    try:
        addr = ipaddress.ip_address(str(ip_text).strip())
    except ValueError:
        return False
    for row in conn.execute("SELECT cidr FROM allowlist").fetchall():
        try:
            if addr in ipaddress.ip_network(row["cidr"], strict=False):
                return True
        except ValueError:
            continue
    return False


def add_to_allowlist(conn, cidr_text: str, label: str, added_by: str):
    try:
        net = ipaddress.ip_network(str(cidr_text).strip(), strict=False)
    except ValueError:
        return None
    if (net.version == 4 and net.prefixlen < 8) or (net.version == 6 and net.prefixlen < 32):
        return None
    cidr = str(net)
    if conn.execute("SELECT id FROM allowlist WHERE cidr=?", (cidr,)).fetchone():
        return cidr, False
    conn.execute(
        "INSERT INTO allowlist (cidr, label, added_by, created_at) VALUES (?, ?, ?, ?)",
        (cidr, label, added_by, now_utc()),
    )
    return cidr, True
