from flask import Flask, render_template

from database import load_attacks

app = Flask(__name__)


@app.route("/")
def home():
    attacks = load_attacks()
    brute_force = sum(attack["kind"] == "brute force" for attack in attacks)
    slow = sum(attack["kind"] == "slow brute force" for attack in attacks)
    spraying = sum(attack["kind"] == "password spraying" for attack in attacks)
    return render_template(
        "dashboard.html",
        attacks=attacks,
        brute_force=brute_force,
        slow=slow,
        spraying=spraying,
    )


if __name__ == "__main__":
    app.run(port=5000)