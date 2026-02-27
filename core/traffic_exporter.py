import json
import os
from datetime import datetime


def save_traffic(entries):
    os.makedirs("traffic_logs", exist_ok=True)

    filename = datetime.now().strftime(
        "traffic_logs/traffic_%Y%m%d_%H%M%S.json"
    )

    formatted = []

    for entry in entries:
        formatted.append({
            "timestamp": entry["timestamp"],
            "request": entry["request"].decode(errors="ignore"),
            "response": entry["response"].decode(errors="ignore")
        })

    with open(filename, "w", encoding="utf-8") as f:
        json.dump(formatted, f, indent=4)

    return filename
