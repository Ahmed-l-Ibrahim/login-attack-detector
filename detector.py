import re
from collections import Counter

LIMIT = 5

failed_by_ip = Counter()

with open("sample_auth.log") as log:
    for line in log:
        if "Failed password" in line:
            match = re.search(r"from (\S+) port \d+ ssh2$", line)
            if match:
                ip = match.group(1)
                failed_by_ip[ip] += 1

for ip, count in failed_by_ip.items():
    if count >= LIMIT:
        print("ALERT: brute force from", ip, "-", count, "failed logins")
    else:
        print("OK:", ip, "-", count, "failed logins")