#!/usr/bin/env python3
"""Legit caller (reports UI): fetches a short-lived token for aud=reports-api, then calls reports.
It still has the bad DEBUG header logging - the point is that what leaks is now worth little.
Usage: CLIENT_SECRET_REPORTS_UI=... client.py <token_service_url> <reports_url> <logfile>"""
import json
import os
import sys
import urllib.request

_, tsvc, reports, logfile = sys.argv
body = json.dumps({"client_id": "reports-ui", "client_secret": os.environ["CLIENT_SECRET_REPORTS_UI"],
                   "audience": "reports-api"}).encode()
with urllib.request.urlopen(urllib.request.Request(f"{tsvc}/token", data=body,
                            headers={"Content-Type": "application/json"}), timeout=5) as r:
    tok = json.load(r)["access_token"]
hdr = {"Authorization": f"Bearer {tok}"}
with open(logfile, "a") as log:
    log.write(f"DEBUG GET {reports}/data headers={hdr}\n")
with urllib.request.urlopen(urllib.request.Request(f"{reports}/data", headers=hdr), timeout=5) as r:
    print("client:", r.status, r.read().decode())
