# reachability-demo

A small project for trying AirSCA's import reachability.

`requirements.txt` pins five vulnerable packages, but the code only imports two of them:

| package  | imported by                          | expected result |
|----------|--------------------------------------|-----------------|
| flask    | `app.py` (`from flask import Flask`) | REACHABLE       |
| requests | `services/http_client.py`            | REACHABLE       |
| pyyaml   | nothing                              | NOT IMPORTED    |
| django   | nothing (`# import django` is only a comment) | NOT IMPORTED |
| jinja2   | nothing directly (Flask uses it internally; transitive use is not analyzed) | NOT IMPORTED |

How to scan it from the UI: sign in as an analyst, open **Scan**, pick
`reachability-demo` in **Project folder**, and click **Scan this project**. The result shows
how many vulnerabilities are reachable and the noise reduction; the Findings page marks each
finding REACHABLE or NOT IMPORTED and can filter by it.
