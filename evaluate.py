import random
from datetime import datetime, timedelta

from detector import find_attacks

ADDRESSES_PER_GROUP = 200

# name: (is it an attack?, failed logins, seconds between them, different usernames)
GROUPS = {
    "Person with a typo": (False, (1, 3), (5, 30), 1),
    "Person who forgot their password": (False, (4, 12), (8, 60), 1),
    "Office sharing one address": (False, (3, 10), (60, 900), 10),
    "Fast brute force": (True, (15, 30), (1, 3), 1),
    "Slow brute force": (True, (15, 30), (10, 120), 1),
    "Password spraying": (True, (8, 15), (30, 180), 15),
}


def make_lines(failures, gap, usernames):
    time = datetime(2026, 1, 1, 9, 0, 0)
    lines = []
    for number in range(random.randint(*failures)):
        user = f"user{number % usernames}"
        lines.append(
            f"{time:%b %d %H:%M:%S} server sshd[1]: "
            f"Failed password for {user} from 192.0.2.1 port 50000 ssh2"
        )
        time += timedelta(seconds=random.randint(*gap))
    return lines


if __name__ == "__main__":
    random.seed(1)
    caught = attackers = false_alarms = innocent = 0

    for name, (is_attack, failures, gap, usernames) in GROUPS.items():
        flagged = 0
        for _ in range(ADDRESSES_PER_GROUP):
            if any(find_attacks(make_lines(failures, gap, usernames))):
                flagged += 1
        print(f"{name}: {flagged} of {ADDRESSES_PER_GROUP} flagged")

        if is_attack:
            attackers += ADDRESSES_PER_GROUP
            caught += flagged
        else:
            innocent += ADDRESSES_PER_GROUP
            false_alarms += flagged

    print()
    print(f"Attackers caught: {caught} of {attackers} ({caught / attackers:.1%})")
    print(f"False alarms: {false_alarms} of {innocent} ({false_alarms / innocent:.1%})")