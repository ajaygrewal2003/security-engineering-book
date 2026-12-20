#!/usr/bin/env python3
"""CloudTrail investigation for a suspected stolen-credential incident.

Method (what an experienced responder does by hand, as code):
  1. Load EVERY record: management AND data events, successes AND failures.
  2. Seed with the IOC(s) from the alert (an IP), and independently find EC2 instance-role
     credentials used from outside the instance's network (the GuardDuty
     InstanceCredentialExfiltration idea): an AssumedRole session whose name is an instance
     id, called from a public IP with no vpcEndpointId.
  3. Pivot to a fixed point:  IP -> access keys used from it -> other IPs those keys were
     used from -> ...   (but never pull in the instance's own internal IPs: the same key is
     being used legitimately by the workload at the same time).
  4. Attacker activity = every call made by a compromised key from an attacker IP.
  5. Blast radius: principals/roles, the source instance, buckets listed, objects read
     (with bytesTransferredOut), denied attempts (= intent: what they TRIED to do next),
     write attempts, regions touched.
  6. Emit a timeline plus containment recommendations.

usage: investigate.py --logs DIR [--ioc-ip IP ...]   -> JSON report on stdout
"""
import argparse, glob, ipaddress, json, os, re

INSTANCE_SESSION = re.compile(r":(i-[0-9a-f]{8,17})$")


# Your own address space. NOTE: do not use ipaddress.is_private -- Python counts the
# documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and others as
# "private", which would silently whitelist exactly the attacker IPs in this lab. Be explicit.
INTERNAL_NETS = [ipaddress.ip_network(n) for n in
                 ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
                  "100.64.0.0/10", "fc00::/7", "::1/128", "fe80::/10")]


def internal(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True  # "AWS Internal", "s3.amazonaws.com", etc.: service principals, not attacker hosts
    return any(a in n for n in INTERNAL_NETS)


def load(path):
    recs = []
    for f in sorted(glob.glob(os.path.join(path, "**", "*.json"), recursive=True)):
        with open(f) as fh:
            recs += json.load(fh).get("Records", [])
    recs.sort(key=lambda r: r["eventTime"])
    return recs


def key_of(r):
    return r.get("userIdentity", {}).get("accessKeyId")


def action(r):
    return f'{r["eventSource"].split(".")[0]}:{r["eventName"]}'


def investigate(recs, ioc_ips):
    attacker_ips = set(ioc_ips)
    # step 2: instance credentials used off-instance
    for r in recs:
        uid = r.get("userIdentity", {})
        if uid.get("type") == "AssumedRole" and INSTANCE_SESSION.search(uid.get("principalId", "")) \
                and not internal(r["sourceIPAddress"]) and not r.get("vpcEndpointId"):
            attacker_ips.add(r["sourceIPAddress"])
    # step 3: pivot to fixed point
    keys = set()
    while True:
        new_keys = {key_of(r) for r in recs if r["sourceIPAddress"] in attacker_ips and key_of(r)}
        new_ips = {r["sourceIPAddress"] for r in recs if key_of(r) in (keys | new_keys)
                   and not internal(r["sourceIPAddress"]) and not r.get("vpcEndpointId")}
        if new_keys <= keys and new_ips <= attacker_ips:
            break
        keys |= new_keys
        attacker_ips |= new_ips
    # step 4
    evil = [r for r in recs if key_of(r) in keys and r["sourceIPAddress"] in attacker_ips]
    principals = sorted({r["userIdentity"]["arn"] for r in evil})
    roles = sorted({r["userIdentity"].get("sessionContext", {}).get("sessionIssuer", {}).get("arn")
                    for r in evil if r["userIdentity"].get("type") == "AssumedRole"})
    instances = sorted({m.group(1) for r in evil
                        for m in [INSTANCE_SESSION.search(r["userIdentity"].get("principalId", ""))] if m})
    exfil, total = [], 0
    for r in evil:
        if r["eventName"] == "GetObject" and "errorCode" not in r:
            b = (r.get("additionalEventData") or {}).get("bytesTransferredOut", 0)
            total += b
            exfil.append({"object": f's3://{r["requestParameters"]["bucketName"]}/{r["requestParameters"]["key"]}',
                          "bytes": b, "time": r["eventTime"], "key": key_of(r), "ip": r["sourceIPAddress"]})
    denied = sorted({action(r) + (f' ({r["requestParameters"]["bucketName"]})'
                                  if r["eventSource"].startswith("s3") and r.get("requestParameters") else "")
                     for r in evil if r.get("errorCode")})
    writes = sorted({action(r) for r in evil if not r.get("readOnly", True)})
    buckets = sorted({r["requestParameters"]["bucketName"] for r in evil
                      if r["eventSource"] == "s3.amazonaws.com" and (r.get("requestParameters") or {}).get("bucketName")})
    report = {
        "attacker_ips": sorted(attacker_ips),
        "access_keys": sorted(keys),
        "principals": principals,
        "roles": roles,
        "source_instance": instances[0] if len(instances) == 1 else instances,
        "first_seen": evil[0]["eventTime"] if evil else None,
        "last_seen": evil[-1]["eventTime"] if evil else None,
        "user_agents": sorted({r["userAgent"] for r in evil}),
        "buckets_touched": buckets,
        "exfiltrated_objects": [e["object"] for e in exfil],
        "exfiltrated_detail": exfil,
        "exfiltrated_bytes": total,
        "denied_actions": denied,
        "write_attempts": writes,
        "timeline": [f'{r["eventTime"]} {r["sourceIPAddress"]:<15} {key_of(r)} {action(r)}'
                     + (f' [{r["errorCode"]}]' if r.get("errorCode") else "")
                     + (f' {r["requestParameters"].get("bucketName", "")}/{r["requestParameters"].get("key", "")}'
                        if r["eventSource"] == "s3.amazonaws.com" and r.get("requestParameters") else "")
                     for r in evil],
        "containment": [
            f"Revoke ALL active sessions of {', '.join(roles)} (IAM console 'Revoke active sessions' = deny policy with "
            "aws:TokenIssueTime condition) -- deleting nothing, rotating nothing else first",
            f"Snapshot EBS volumes of {', '.join(instances)} and capture memory BEFORE terminating it",
            "Enforce IMDSv2 (HttpTokens=required, hop limit 1) on every instance; fix the SSRF",
            "Block attacker IPs at the edge only as a speed bump (they will change)",
            "Notify data owners/legal: customer exports and a production DB backup were read",
        ],
    }
    return report


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--logs", required=True)
    ap.add_argument("--ioc-ip", action="append", default=[])
    a = ap.parse_args()
    print(json.dumps(investigate(load(a.logs), a.ioc_ip), indent=2))


if __name__ == "__main__":
    main()
