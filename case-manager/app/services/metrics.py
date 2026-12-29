from datetime import datetime


def calculate_mttr(conn):
    closed = conn.execute(
        "SELECT created_at, closed_at FROM incidents WHERE status='closed' AND closed_at != ''"
    ).fetchall()
    if not closed:
        return "N/A"

    total_seconds = 0
    valid_count = 0
    fmt = "%Y-%m-%d %H:%M:%S UTC"

    for row in closed:
        try:
            start = datetime.strptime(row["created_at"], fmt)
            end = datetime.strptime(row["closed_at"], fmt)
            total_seconds += (end - start).total_seconds()
            valid_count += 1
        except ValueError:
            pass

    if valid_count == 0:
        return "N/A"

    avg_seconds = total_seconds / valid_count
    hours = int(avg_seconds // 3600)
    minutes = int((avg_seconds % 3600) // 60)
    return f"{hours}h {minutes}m"
