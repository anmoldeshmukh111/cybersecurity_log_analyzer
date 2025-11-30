import re
import csv
from collections import defaultdict

LOG_FILE = "sample_logs.txt"
OUTPUT_FILE = "security_report.csv"

FAILED_LOGIN = " 403"
SERVER_ERROR = " 500"
TRAVERSAL = r"\.\./"
SENSITIVE = r"/etc/shadow"

def analyze_logs():
    counts = defaultdict(int)

    with open(LOG_FILE, "r") as f:
        logs = f.readlines()

    for line in logs:
        if FAILED_LOGIN in line:
            counts["Failed Logins"] += 1
        if SERVER_ERROR in line:
            counts["Server Errors"] += 1
        if re.search(TRAVERSAL, line):
            counts["Directory Traversal"] += 1
        if re.search(SENSITIVE, line):
            counts["Sensitive File Access"] += 1

    with open(OUTPUT_FILE, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Issue Type", "Count"])
        for issue, cnt in counts.items():
            writer.writerow([issue, cnt])

    print("Security report generated: security_report.csv")

if __name__ == "__main__":
    analyze_logs()
