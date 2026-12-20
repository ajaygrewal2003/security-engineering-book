#!/usr/bin/env python3
"""Regenerates exploit/attack_auth.log and data/benign_auth.log (deterministic)."""
import os
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
T0 = datetime(2026, 11, 3, 9, 0, 0, tzinfo=timezone.utc)
pid = [4000]


def bsd(t):  # classic syslog: "Nov  3 09:00:01"
    return t.strftime("%b ") + f"{t.day:>2}" + t.strftime(" %H:%M:%S")


def iso(t):  # rsyslog RSYSLOG_FileFormat: "2026-11-03T09:00:01.000000+00:00"
    return t.strftime("%Y-%m-%dT%H:%M:%S.000000+00:00")


def line(t, msg, host="web1", fmt=bsd):
    pid[0] += 1
    return f"{fmt(t)} {host} sshd[{pid[0]}]: {msg}\n"


def at(s):
    return T0 + timedelta(seconds=s)


attack = []
# Attacker A (IPv4): "low and slow" -- 3 guesses a minute for 5 minutes, mixes real and
# invalid usernames, then gets in with a password. Never more than 3 failures in any one
# calendar minute.
ip = "203.0.113.66"
users = ["root", "admin", "deploy", "oracle", "deploy", "test", "deploy", "ubuntu",
         "deploy", "root", "deploy", "git", "deploy", "pi", "deploy"]
s = 30
for i, u in enumerate(users):
    if u in ("admin", "oracle", "test", "ubuntu", "git", "pi"):
        attack.append(line(at(s), f"Invalid user {u} from {ip} port {50000+i}"))
        attack.append(line(at(s + 1), f"Failed password for invalid user {u} from {ip} port {50000+i} ssh2"))
    else:
        attack.append(line(at(s), f"Failed password for {u} from {ip} port {50000+i} ssh2"))
    s += 20
attack.append(line(at(s + 15), f"Accepted password for deploy from {ip} port 50999 ssh2"))
attack.append(line(at(s + 15), "pam_unix(sshd:session): session opened for user deploy(uid=1001) by (uid=0)"))

# Attacker B (IPv6) hits a second host whose rsyslog writes ISO-8601 timestamps and which
# uses keyboard-interactive/PAM auth. 10 quick failures, then success.
ip6 = "2001:db8:bad::66"
for i in range(10):
    attack.append(line(at(600 + i * 4), f"Failed keyboard-interactive/pam for svc-web from {ip6} port {41000+i} ssh2",
                       host="bastion1", fmt=iso))
attack.append(line(at(650), f"Accepted keyboard-interactive/pam for svc-web from {ip6} port 41999 ssh2",
                   host="bastion1", fmt=iso))

benign = []
# fat-fingered human: 3 failures then success
for i in range(3):
    benign.append(line(at(10 + i * 5), f"Failed password for alice from 192.0.2.10 port {40000+i} ssh2"))
benign.append(line(at(30), "Accepted password for alice from 192.0.2.10 port 40010 ssh2"))
# internet background radiation: 60 failures, never succeeds
for i in range(60):
    u = ["root", "admin", "user"][i % 3]
    msg = (f"Failed password for {u} from 198.51.100.200 port {30000+i} ssh2" if u == "root"
           else f"Failed password for invalid user {u} from 198.51.100.200 port {30000+i} ssh2")
    benign.append(line(at(100 + i), msg))
# monitoring host: frequent key-based logins
for i in range(20):
    benign.append(line(at(5 + i * 30), "Accepted publickey for nagios from 10.0.0.9 port 22000 ssh2: ED25519 SHA256:abc"))
# failures from one IP, success from a *different* IP (same user on VPN reconnect)
for i in range(9):
    benign.append(line(at(900 + i * 3), f"Failed password for bob from 192.0.2.20 port {41000+i} ssh2"))
benign.append(line(at(940), "Accepted password for bob from 192.0.2.21 port 41100 ssh2"))
# slow failures spread over 3 hours, then success (outside any reasonable window)
for i in range(8):
    benign.append(line(at(1000 + i * 1500), f"Failed password for carol from 192.0.2.30 port {42000+i} ssh2"))
benign.append(line(at(1000 + 8 * 1500 + 3600), "Accepted password for carol from 192.0.2.30 port 42100 ssh2"))
benign.sort(key=lambda l: l[:15])

with open(os.path.join(HERE, "..", "exploit", "attack_auth.log"), "w") as fh:
    fh.writelines(attack)
with open(os.path.join(HERE, "benign_auth.log"), "w") as fh:
    fh.writelines(benign)
print(f"attack: {len(attack)} lines, benign: {len(benign)} lines")
