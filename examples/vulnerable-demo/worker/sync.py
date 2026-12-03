# DEMO FILE: Intentionally contains bill-shock risks for testing bill-shock-guard.
import requests


def poll_forever():
    # RISK (CRITICAL): Unbounded while True loop calling an external API with no backoff/limit
    while True:
        res = requests.get("https://api.example.com/paid-endpoint")
        if res.status_code == 200:
            print("Synced")
