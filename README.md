# Login Attack Detector

![Tests](https://github.com/Ahmed-l-Ibrahim/login-attack-detector/actions/workflows/tests.yml/badge.svg)

Watches a Linux server's SSH login log, spots break-in attempts as they happen, and sends an alert to your phone.

![Dashboard showing detected attacks](dashboard.png)

*Shown with simulated attacks.*

## What it catches

| Attack | How it's spotted |
|---|---|
| Brute force | 5 failed logins from one address within 1 minute |
| Slow brute force | 10 failed logins on one username within 10 minutes |
| Password spraying | 5 different usernames from one address within 10 minutes |

## How it works

1. `watch.py` reads new lines from the log as they are written.
2. `detector.py` keeps the last 10 minutes of failures for each address and checks them against the rules.
3. Attacks are saved in PostgreSQL, shown on a Flask dashboard and sent to a phone with ntfy.

## How well it works

I tested it on 1,200 simulated visitors, half of them attackers.

| | Attackers caught | False alarms |
|---|---|---|
| First version | 66.7% | 0.2% |
| With the slow brute force rule | 97.0% | 12.5% |

The first version missed every slow brute force attack. Adding a rule for them fixed that, but some people who forgot their password now get flagged too. I kept the rule because missing a break-in is usually worse than an extra alert.

This is simulated traffic, so results on a real server would be different. You can run it yourself with `python3 evaluate.py`.

## Run it

You need Docker.

```bash
git clone https://github.com/Ahmed-l-Ibrahim/login-attack-detector.git
cd login-attack-detector
docker compose up --build -d
docker compose exec watcher python simulate.py
```

Then open http://localhost:5000. The last command writes fake failed logins to a practice log, so nothing real is attacked.

For phone alerts, set `NTFY_TOPIC` to a secret channel name before you start it, and subscribe to that name in the ntfy app.

## Tests

```bash
pip install pytest
python3 -m pytest
```

One test covers an attacker who types a fake address as their username to frame someone else. The detector still finds the real address.

## What I'd add next

- Catch attacks that come from many addresses at once
- Block an attacker's address automatically