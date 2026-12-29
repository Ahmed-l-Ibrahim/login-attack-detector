import re
from collections import defaultdict, deque
from datetime import datetime, timedelta

YEAR = 2026

BRUTE_FORCE_LIMIT = 5
BRUTE_FORCE_WINDOW = timedelta(minutes=1)

SPRAY_LIMIT = 5
SPRAY_WINDOW = timedelta(minutes=10)

FAILED_LOGIN = re.compile(
    r"Failed password for (?:invalid user )?(.*) from (\S+) port \d+ ssh2$"
)


def find_attacks(lines):
    failures = defaultdict(deque)
    attacks = []

    for line in lines:
        match = FAILED_LOGIN.search(line)
        if not match:
            continue

        user, ip = match.groups()
        time = datetime.strptime(f"{YEAR} {line[:15]}", "%Y %b %d %H:%M:%S")

        recent = failures[ip]
        recent.append((time, user))
        while time - recent[0][0] > SPRAY_WINDOW:
            recent.popleft()

        last_minute = [t for t, u in recent if time - t <= BRUTE_FORCE_WINDOW]
        users = {u for t, u in recent}

        if len(last_minute) >= BRUTE_FORCE_LIMIT and ("brute force", ip) not in attacks:
            attacks.append(("brute force", ip))
        if len(users) >= SPRAY_LIMIT and ("password spraying", ip) not in attacks:
            attacks.append(("password spraying", ip))

    return attacks


if __name__ == "__main__":
    with open("sample_auth.log") as log:
        attacks = find_attacks(log)

    for kind, ip in attacks:
        print(f"ALERT: {kind} from {ip}")
    print("Attacks found:", len(attacks))