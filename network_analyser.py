
import csv
import os


def analyse_network_logs(file_path):

    if not os.path.exists(file_path):
        raise ValueError("Network log file not found.")

    logs = []

    with open(file_path, "r", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file, skipinitialspace=True)

        if not reader.fieldnames:
            raise ValueError("CSV file is empty.")

        reader.fieldnames = [name.strip() for name in reader.fieldnames]

        required_columns = ["source_ip", "status"]

        missing_columns = [
            column for column in required_columns
            if column not in reader.fieldnames
        ]

        if missing_columns:
            raise ValueError(
                "Missing required columns: " + ", ".join(missing_columns)
            )

        for row in reader:
            row = {
                key.strip(): value.strip()
                for key, value in row.items()
                if key is not None and value is not None
            }
            logs.append(row)

    if not logs:
        raise ValueError("CSV file contains no records.")

    total_logs = len(logs)
    allowed = 0
    denied = 0
    denied_by_ip = {}

    for log in logs:
        status = log["status"].upper()
        source_ip = log["source_ip"]

        if status == "ALLOWED":
            allowed += 1

        elif status == "DENIED":
            denied += 1
            denied_by_ip[source_ip] = denied_by_ip.get(source_ip, 0) + 1

    warnings = []

    for ip, count in denied_by_ip.items():
        if count >= 3:
            warnings.append(
                f"IP {ip} has {count} denied connections."
            )

    score = len(warnings)

    if score >= 3:
        severity = "High"
        recommendation = "Investigate repeated denied connection activity."
    elif score >= 1:
        severity = "Medium"
        recommendation = "Review IP addresses with repeated denied connections."
    else:
        severity = "Low"
        recommendation = "No repeated denied connection pattern detected."

    explanations = warnings.copy()

    return {
        "total_logs": total_logs,
        "allowed_connections": allowed,
        "denied_connections": denied,
        "warnings": warnings,
        "explanations": explanations,
        "score": score,
        "severity": severity,
        "recommendation": recommendation
    }
