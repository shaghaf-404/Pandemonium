"""Create or rotate the service identities that Red and Blue use to submit evidence.

    python grc/tools/make_services.py grc/var/services.json                 create svc-red and svc-blue
    python grc/tools/make_services.py grc/var/services.json --rotate svc-red   new token, the old one still works
    python grc/tools/make_services.py grc/var/services.json --retire svc-red   the old token stops working

The file stores SHA-256 digests only. A raw token is printed once on stdout: save it in a private place and hand it
to that team only. Existing identities are never replaced. Restart GRC after a change so that it reads the file again.
"""

import argparse
import hashlib
import json
import os
import secrets
import sys
from pathlib import Path

DEFAULTS = {"svc-red": ["submit_findings"], "svc-blue": ["submit_incidents"]}


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def read(target):
    return json.loads(target.read_text(encoding="utf-8")) if target.exists() else {}


def write(target, services):
    """Replace the file in one step, so a crash cannot leave half a file."""
    target.parent.mkdir(parents=True, exist_ok=True)
    partial = target.with_name(target.name + ".new")
    partial.write_text(json.dumps(services, indent=2) + "\n", encoding="utf-8")
    partial.chmod(0o600)
    os.replace(partial, target)


def digests(entry):
    value = entry["token_sha256"]
    return [value] if isinstance(value, str) else list(value)


def create(target, wanted=DEFAULTS):
    """Add the missing identities and return their new tokens."""
    services, tokens = read(target), {}
    for name, permissions in wanted.items():
        if name not in services:
            tokens[name] = secrets.token_urlsafe(32)
            services[name] = {"token_sha256": digest(tokens[name]), "permissions": list(permissions)}
    if tokens:
        write(target, services)
    return tokens


def rotate(target, name):
    services = read(target)
    if name not in services:
        raise SystemExit(f"{name} is not in {target}")
    if len(digests(services[name])) > 1:
        raise SystemExit(f"{name} already has a previous token. Run --retire {name} first")
    token = secrets.token_urlsafe(32)
    services[name]["token_sha256"] = [digest(token), *digests(services[name])]
    write(target, services)
    return {name: token}


def retire(target, name):
    services = read(target)
    if name not in services:
        raise SystemExit(f"{name} is not in {target}")
    services[name]["token_sha256"] = digests(services[name])[0]
    write(target, services)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("target", type=Path)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--rotate", metavar="SERVICE")
    action.add_argument("--retire", metavar="SERVICE")
    args = parser.parse_args()
    if args.retire:
        retire(args.target, args.retire)
        print(f"{args.retire}: only the newest token is valid after GRC restarts", file=sys.stderr)
        return
    tokens = rotate(args.target, args.rotate) if args.rotate else create(args.target)
    if not tokens:
        print(f"{args.target}: all service identities already exist, nothing changed", file=sys.stderr)
    for name, token in tokens.items():
        print(f"{name} {token}")


if __name__ == "__main__":
    main()
