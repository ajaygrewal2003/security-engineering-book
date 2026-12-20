#!/usr/bin/env python3
"""Legit caller (the reports UI) - with DEBUG logging of request headers, a very common leak.
Usage: API_KEY=... client.py <token_service_url|-> <reports_url> <logfile>"""
import os
import sys
import urllib.request

_, _, reports, logfile = sys.argv
hdr = {"Authorization": f"Bearer {os.environ['API_KEY']}"}
with open(logfile, "a") as log:
    log.write(f"DEBUG GET {reports}/data headers={hdr}\n")
with urllib.request.urlopen(urllib.request.Request(f"{reports}/data", headers=hdr), timeout=5) as r:
    print("client:", r.status, r.read().decode())
