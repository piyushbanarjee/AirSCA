"""Outbound HTTP helper of the demo app."""

import requests


def fetch_status(url: str) -> int:
    return requests.get(url, timeout=5).status_code
