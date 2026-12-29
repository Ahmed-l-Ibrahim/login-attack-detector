import time
from datetime import datetime

with open("live_auth.log", "a") as log:
    for attempt in range(1, 7):
        now = datetime.now()
        log.write(f"{now:%b %d %H:%M:%S} server sshd[1]: Failed password for root from 203.0.113.99 port 50000 ssh2\n")
        log.flush()
        print("Fake failed login", attempt)
        time.sleep(1)