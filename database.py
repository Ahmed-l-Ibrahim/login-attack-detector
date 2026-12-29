import os

import psycopg

CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS attacks (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind TEXT NOT NULL,
    ip TEXT NOT NULL,
    detected_at TIMESTAMP NOT NULL,
    UNIQUE (kind, ip, detected_at)
)
"""

INSERT_ATTACK = """
INSERT INTO attacks (kind, ip, detected_at)
VALUES (%s, %s, %s)
ON CONFLICT DO NOTHING
"""


def save_attacks(attacks):
    with psycopg.connect(os.environ["DETECTOR_DB_URL"]) as db:
        db.execute(CREATE_TABLE)
        for attack in attacks:
            db.execute(INSERT_ATTACK, attack)