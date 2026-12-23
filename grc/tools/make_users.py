"""Create a GRC users file with fresh random tokens.

    python grc/tools/make_users.py grc/var/users.json ciso-01:ciso owner-web:risk_owner:WEB-01,DB-01 \
        compliance-01:compliance_officer auditor-01:auditor admin-01:administrator viewer-01:viewer

Each argument is user:role[:asset,asset]. The file stores only SHA-256 digests.
The raw tokens are printed once on stdout; hand them to the users and do not commit them.
"""

import hashlib
import json
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from auth import ROLES  # noqa: E402


def main(argv):
    if len(argv) < 2:
        raise SystemExit(__doc__)
    target, users, tokens = Path(argv[0]), {}, {}
    for spec in argv[1:]:
        parts = spec.split(":")
        if len(parts) not in (2, 3) or parts[1] not in ROLES:
            raise SystemExit(f"bad spec {spec!r}: use user:role[:assets], role one of {', '.join(ROLES)}")
        token = secrets.token_urlsafe(24)
        users[parts[0]] = {"token_sha256": hashlib.sha256(token.encode()).hexdigest(), "roles": [parts[1]]}
        if len(parts) == 3:
            users[parts[0]]["assets"] = [a for a in parts[2].split(",") if a]
        tokens[parts[0]] = token
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(users, indent=2) + "\n")
    print(f"wrote {target} (digests only). Tokens, shown once:")
    for user, token in tokens.items():
        print(f"  {user:16} {token}")


if __name__ == "__main__":
    main(sys.argv[1:])
