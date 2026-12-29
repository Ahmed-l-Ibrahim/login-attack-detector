import os

import psycopg
from psycopg.rows import dict_row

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

SELECT_ATTACKS = """
SELECT kind, ip, detected_at
FROM attacks
ORDER BY detected_at DESC
"""


def connect():
    return psycopg.connect(os.environ["DETECTOR_DB_URL"], row_factory=dict_row)


def save_attacks(attacks):
    with connect() as db:
        db.execute(CREATE_TABLE)
        for attack in attacks:
            db.execute(INSERT_ATTACK, attack)


def load_attacks():
    with connect() as db:
        db.execute(CREATE_TABLE)
        return db.execute(SELECT_ATTACKS).fetchall()