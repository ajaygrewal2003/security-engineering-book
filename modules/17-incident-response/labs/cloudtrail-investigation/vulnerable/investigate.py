#!/usr/bin/env python3
"""NAIVE CloudTrail investigation, written in a hurry at 2 a.m.

  * "grep for the IP from the alert" -- no pivoting from IP to credential and back
  * reads management events only (data events are 'too noisy')
  * drops failed calls ("AccessDenied means nothing happened")

usage: investigate.py --logs DIR --ioc-ip IP   -> JSON report on stdout
"""
import argparse, glob, json, os


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--logs", required=True)
    ap.add_argument("--ioc-ip", required=True)
    a = ap.parse_args()
    recs = []
    for f in glob.glob(os.path.join(a.logs, "*.json")):
        recs += json.load(open(f))["Records"]
    hits = [r for r in recs if r.get("managementEvent") and r["sourceIPAddress"] == a.ioc_ip
            and "errorCode" not in r]
    hits.sort(key=lambda r: r["eventTime"])
    report = {
        "attacker_ips": [a.ioc_ip],
        "access_keys": sorted({r["userIdentity"].get("accessKeyId") for r in hits}),
        "principals": sorted({r["userIdentity"]["arn"] for r in hits}),
        "source_instance": None,
        "first_seen": hits[0]["eventTime"] if hits else None,
        "last_seen": hits[-1]["eventTime"] if hits else None,
        "exfiltrated_objects": [r["requestParameters"]["bucketName"] + "/" + r["requestParameters"]["key"]
                                for r in hits if r["eventName"] == "GetObject"],
        "denied_actions": [],
        "timeline": [f'{r["eventTime"]} {r["eventSource"].split(".")[0]}:{r["eventName"]}' for r in hits],
    }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
