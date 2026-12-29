import time

from alerts import send_alert
from database import save_attacks
from detector import find_attacks

LOG_FILE = "live_auth.log"


def follow(path):
    with open(path) as log:
        log.seek(0, 2)
        line = ""
        while True:
            line += log.readline()
            if line.endswith("\n"):
                yield line
                line = ""
            else:
                time.sleep(0.5)


if __name__ == "__main__":
    print("Watching", LOG_FILE)
    for kind, ip, when in find_attacks(follow(LOG_FILE)):
        message = f"{kind} from {ip} at {when}"
        print("ALERT:", message, flush=True)
        save_attacks([(kind, ip, when)])
        send_alert(message)