import re
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta

BRUTE_FORCE_LIMIT = 5
BRUTE_FORCE_WINDOW = timedelta(minutes=1)

SLOW_BRUTE_FORCE_LIMIT = 10
SPRAY_LIMIT = 5
LONG_WINDOW = timedelta(minutes=10)

ALERT_AGAIN_AFTER = timedelta(hours=1)

FAILED_LOGIN = re.compile(
    r"Failed password for (?:invalid user )?(.*) from (\S+) port \d+ ssh2$"
)


def parse_time(line):
    now = datetime.now()
    time = datetime.strptime(f"{now.year} {line[:15]}", "%Y %b %d %H:%M:%S")
    if time > now + timedelta(days=1):
        time = time.replace(year=now.year - 1)
    return time


def find_attacks(lines):
    failures = defaultdict(deque)
    last_alert = {}

    for line in lines:
        match = FAILED_LOGIN.search(line)
        if not match:
            continue

        user, ip = match.groups()
        time = parse_time(line)

        recent = failures[ip]
        recent.append((time, user))
        while time - recent[0][0] > LONG_WINDOW:
            recent.popleft()

        last_minute = [t for t, u in recent if time - t <= BRUTE_FORCE_WINDOW]
        failures_by_user = Counter(u for t, u in recent)

        kinds = []
        if len(last_minute) >= BRUTE_FORCE_LIMIT:
            kinds.append("brute force")
        elif max(failures_by_user.values()) >= SLOW_BRUTE_FORCE_LIMIT:
            kinds.append("slow brute force")
        if len(failures_by_user) >= SPRAY_LIMIT:
            kinds.append("password spraying")

        for kind in kinds:
            previous = last_alert.get((kind, ip))
            if previous is None or time - previous > ALERT_AGAIN_AFTER:
                last_alert[(kind, ip)] = time
                yield kind, ip, time


if __name__ == "__main__":
    from database import save_attacks

    with open("sample_auth.log") as log:
        attacks = list(find_attacks(log))

    for kind, ip, time in attacks:
        print(f"ALERT: {kind} from {ip} at {time}")
    print("Attacks found:", len(attacks))

    save_attacks(attacks)