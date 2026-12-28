import re
from collections import defaultdict, deque
from datetime import datetime, timedelta

YEAR = 2026
LIMIT = 5
WINDOW = timedelta(minutes=1)

recent_failures = defaultdict(deque)
attackers = set()

with open("sample_auth.log") as log:
    for line in log:
        if "Failed password" not in line:
            continue

        match = re.search(r"from (\S+) port \d+ ssh2$", line)
        if not match:
            continue

        ip = match.group(1)
        time = datetime.strptime(f"{YEAR} {line[:15]}", "%Y %b %d %H:%M:%S")

        times = recent_failures[ip]
        times.append(time)
        while time - times[0] > WINDOW:
            times.popleft()

        if len(times) >= LIMIT and ip not in attackers:
            attackers.add(ip)
            print(f"ALERT: brute force from {ip} - {len(times)} failed logins within 1 minute")

print("Attackers found:", len(attackers))