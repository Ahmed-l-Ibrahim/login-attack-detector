import os
import urllib.request


def send_alert(message):
    topic = os.environ.get("NTFY_TOPIC")
    if not topic:
        return

    request = urllib.request.Request(
        f"https://ntfy.sh/{topic}",
        data=message.encode(),
        headers={"Title": "Login attack detected", "Priority": "high"},
    )
    try:
        urllib.request.urlopen(request, timeout=5).close()
    except OSError as error:
        print("Could not send alert:", error)