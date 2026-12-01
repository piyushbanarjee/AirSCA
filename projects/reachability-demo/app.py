"""Tiny demo web app for the AirSCA reachability walkthrough."""

from flask import Flask

# import django  (decoy: a comment is not an import, so django stays "not imported")
from services.http_client import fetch_status

app = Flask(__name__)


@app.route("/health")
def health() -> dict[str, int]:
    return {"upstream": fetch_status("http://127.0.0.1:9000/health")}


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
