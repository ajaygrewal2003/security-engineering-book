#!/usr/bin/env python3
"""Regenerates ../exploit/attack_cloudtrail.jsonl and benign_cloudtrail.jsonl.

The events are trimmed-down but structurally faithful CloudTrail records. Two
log pipelines feed this SIEM: the native CloudTrail->S3->SQS path (faithful JSON)
and a legacy syslog forwarder that lower-cases some fields and percent-encodes
ARNs. That inconsistency is realistic: it is exactly what bites naive rules.
"""
import json, os
from datetime import datetime, timedelta, timezone

ACCT = "111122223333"
T0 = datetime(2026, 11, 3, 9, 0, 0, tzinfo=timezone.utc)
HERE = os.path.dirname(os.path.abspath(__file__))


def ts(minutes):
    return (T0 + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


def login(user, minutes, mfa="No", result="Success", arn=None, ip="198.51.100.7",
          event_name="ConsoleLogin", source="signin.amazonaws.com"):
    return {"eventVersion": "1.08", "eventTime": ts(minutes), "eventSource": source,
            "eventName": event_name, "awsRegion": "us-east-1", "sourceIPAddress": ip,
            "userAgent": "Mozilla/5.0", "eventType": "AwsConsoleSignIn",
            "recipientAccountId": ACCT,
            "userIdentity": {"type": "IAMUser", "accountId": ACCT,
                             "arn": arn or f"arn:aws:iam::{ACCT}:user/{user}",
                             "principalId": "AIDA" + user.upper().replace("+", "X")[:12],
                             "userName": user},
            "responseElements": {"ConsoleLogin": result},
            "additionalEventData": {"LoginTo": "https://console.aws.amazon.com/",
                                    "MobileVersion": "No", "MFAUsed": mfa}}


def create_key(user, minutes, arn=None, target=None, ip="198.51.100.7", error=None,
               event_name="CreateAccessKey", source="iam.amazonaws.com", itype="IAMUser"):
    e = {"eventVersion": "1.08", "eventTime": ts(minutes), "eventSource": source,
         "eventName": event_name, "awsRegion": "us-east-1", "sourceIPAddress": ip,
         "userAgent": "AWS Internal", "eventType": "AwsApiCall", "recipientAccountId": ACCT,
         "userIdentity": {"type": itype, "accountId": ACCT,
                          "arn": arn or f"arn:aws:iam::{ACCT}:user/{user}",
                          "userName": user},
         "requestParameters": {"userName": target or user}}
    if error:
        e["errorCode"], e["errorMessage"] = error, "User is not authorized"
    else:
        e["responseElements"] = {"accessKey": {"accessKeyId": "AKIAEXAMPLE" + str(minutes),
                                               "status": "Active", "userName": target or user}}
    return e


def noise(minutes, name="DescribeInstances", user="alice"):
    return {"eventTime": ts(minutes), "eventSource": "ec2.amazonaws.com", "eventName": name,
            "userIdentity": {"type": "IAMUser", "arn": f"arn:aws:iam::{ACCT}:user/{user}"},
            "sourceIPAddress": "10.0.0.5"}


attack = [
    # 1. legacy forwarder lower-cased eventName/MFAUsed and percent-encoded the '+' in the ARN
    login("dev+ops", 0, mfa="NO", event_name="consolelogin",
          arn=f"arn:aws:iam::{ACCT}:user/dev%2Bops", ip="203.0.113.50"),
    noise(3, user="dev+ops"),
    create_key("dev+ops", 9, target="dev+ops", ip="203.0.113.50"),
    # 2. email-style username, ARN double-encoded (%2540 -> %40 -> @), mixed-case source/value
    login("carol@corp", 20, mfa="no", source="Signin.amazonaws.com",
          arn=f"arn:aws:iam::{ACCT}:user/carol%2540corp", ip="203.0.113.51"),
    create_key("carol@corp", 31, target="svc-backup", ip="203.0.113.51"),
    # 3. percent-encoded character inside the event name ("%4C" = "L")
    login("eve", 40, mfa="No", event_name="Console%4Cogin", ip="203.0.113.52"),
    create_key("eve", 44, event_name="createaccesskey", ip="203.0.113.52"),
]

benign = [
    login("alice", 0, mfa="Yes", ip="192.0.2.10"),
    create_key("alice", 5, ip="192.0.2.10"),                       # MFA used: fine
    login("alice2", 1, mfa="YES", ip="192.0.2.10"),                 # MFA in caps: fine
    create_key("alice2", 4, ip="192.0.2.10"),
    login("bob", 10, mfa="No", ip="192.0.2.11"),                   # no MFA but no key
    noise(12, user="bob"),
    create_key("ci-deployer", 15, itype="AssumedRole",             # automation, no console
               arn=f"arn:aws:sts::{ACCT}:assumed-role/ci-deployer/gha-run-1234",
               target="ci-bot", ip="10.0.1.2"),
    login("dave", 20, mfa="No", ip="192.0.2.12"),
    create_key("dave", 20 + 125, ip="192.0.2.12"),                 # outside 1 h window
    login("erin", 30, mfa="No", ip="192.0.2.13"),
    create_key("frank", 34, ip="192.0.2.14"),                      # different principal
    login("gina", 40, mfa="No", result="Failure", ip="192.0.2.15"),
    create_key("gina", 42, ip="192.0.2.15", error="AccessDenied"),  # failed login, failed call
    login("harry", 50, mfa="No", ip="192.0.2.16"),
    create_key("harry", 52, ip="192.0.2.16", error="AccessDenied"),  # call denied
    login("ivan", 60, mfa="Yes", ip="192.0.2.17"),
    create_key("ivan", 61, ip="192.0.2.17", event_name="ListAccessKeys"),
    login("judy", 70, mfa="No", ip="192.0.2.18"),
    create_key("judy", 75, ip="192.0.2.18", event_name="CreateAccessKeyPair"),  # look-alike name
]

with open(os.path.join(HERE, "..", "exploit", "attack_cloudtrail.jsonl"), "w") as fh:
    fh.writelines(json.dumps(e) + "\n" for e in attack)
with open(os.path.join(HERE, "benign_cloudtrail.jsonl"), "w") as fh:
    fh.writelines(json.dumps(e) + "\n" for e in benign)
print(f"wrote {len(attack)} attack and {len(benign)} benign events")
