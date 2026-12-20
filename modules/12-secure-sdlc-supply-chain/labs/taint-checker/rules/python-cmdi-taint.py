# Test fixture for python-cmdi-taint.yaml (run: semgrep --test rules/)
import os
import shlex
import subprocess

from flask import request


def ping():
    host = request.args.get("host")
    # ruleid: python-cmdi-taint
    os.system("ping -c 1 " + host)


def archive():
    name = input("archive name: ")
    cmd = "tar czf /tmp/{}.tgz data/".format(name)
    # ruleid: python-cmdi-taint, python-subprocess-shell-true
    subprocess.run(cmd, shell=True)


def argv_list():
    host = request.args.get("host")
    # ok: python-cmdi-taint
    subprocess.run(["ping", "-c", "1", "--", host])


def quoted():
    host = request.args.get("host")
    # ok: python-cmdi-taint
    os.system("ping -c 1 " + shlex.quote(host))


def constant():
    # ok: python-cmdi-taint, python-subprocess-shell-true
    subprocess.run("ls -l /tmp", shell=True)
