"""Central asset profile validation (SRS M01-01, M01-02).

Every path that accepts, loads or publishes an asset profile goes through
``violations()``: API create/update, bulk import, the startup file, stored
database versions and publication. The dashboard form posts to the same API.

The rules are stricter than the shared contract (contracts/schemas/
asset_profile.schema.json), which stays unchanged so Red and Blue keep working:
whatever GRC accepts also satisfies the contract (see docs/adr/ADR-005).

Legacy data is never completed by guessing. The only automatic mapping is the
documented alias ``ip`` -> ``ip_or_url`` (``upgrade_legacy``), applied to stored
and file data, not to new API requests. Anything still incomplete is
quarantined: kept in the database, not published, and listed for an operator to
complete with ``tools/migrate_assets.py``.
"""

import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from jsonschema import Draft7Validator
from referencing import Registry, Resource

from recovery import OBJECTIVES, RecoveryValidationError, downtime_violation, field_violations

GRC = Path(__file__).resolve().parent
COMMON = json.loads((GRC.parent / "contracts/schemas/common.schema.json").read_text(encoding="utf-8"))
SCHEMA = GRC / "schemas/asset_profile.strict.schema.json"
STRICT = Draft7Validator(json.loads(SCHEMA.read_text(encoding="utf-8")),
                         registry=Registry().with_resource(COMMON["$id"], Resource.from_contents(COMMON)))
REQUIRED = tuple(STRICT.schema["required"])
TEXT_FIELDS = ("asset_id", "hostname", "ip_or_url", "owner", "criticality_tier")
URL_SCHEMES = {"http", "https", "ssh", "ftp", "sftp", "smtp", "ldap", "ldaps", "rdp", "tcp", "udp"}
LABEL = re.compile(r"^(?!-)[A-Za-z0-9_-]{1,63}(?<!-)$")
# Set by the server on stored versions; never part of what a client submits.
SERVER_KEYS = ("profile_version", "updated_at", "updated_by", "criticality_level")


# Inventories that ship with GRC. Each one belongs to its own database (storage.claim_inventory).
INVENTORIES = {"demo": GRC / "examples/assets.json", "team": GRC / "examples/assets.team-draft.json"}


class AssetValidationError(RecoveryValidationError):
    """An invalid asset profile. Subclasses the BIA error so every caller answers 422 the same way."""

    def __init__(self, subject, violations):
        self.subject = subject
        self.violations = violations
        ValueError.__init__(self, f"Invalid asset profile for {subject}: "
                                  + "; ".join(v["message"] for v in violations))


def violation(constraint, field, message):
    return {"constraint": constraint, "field": field, "message": message}


def valid_hostname(value):
    name = value[:-1] if value.endswith(".") else value
    labels = name.split(".")
    if len(name) > 253 or not all(LABEL.match(label) for label in labels):
        return False
    if all(label.isdigit() for label in labels):  # looks like an IPv4 address: it must be a real one
        return valid_ip(name)
    return True


def valid_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def valid_address(value):
    """An IP address, or a URL with a known scheme and a valid host and port."""
    if valid_ip(value):
        return True
    if any(c.isspace() for c in value) or "://" not in value:
        return False
    try:
        parts = urlsplit(value)
        parts.port  # noqa: B018 - raises ValueError when out of range
    except ValueError:
        return False
    return parts.scheme.lower() in URL_SCHEMES and bool(parts.hostname) and (
        valid_ip(parts.hostname) or valid_hostname(parts.hostname))


class QuarantinedAsset(Exception):
    """A stored profile that is incomplete is reported, never published."""

    def __init__(self, asset_id, found):
        self.violations = found
        super().__init__(f"Asset {asset_id} is quarantined: its stored profile is incomplete")


def violations(profile):
    """Every problem with one profile (an empty list means it is valid)."""
    if not isinstance(profile, dict):
        return [violation("type", "asset", "An asset profile must be a JSON object")]
    found, bad = [], set()

    def add(constraint, field, message):
        bad.add(field)
        found.append(violation(constraint, field, message))

    for field in REQUIRED:
        value = profile.get(field)
        if field not in profile:
            add("required", field, f"{field} is required")
        elif value is None:
            add("not_null", field, f"{field} must not be null")
        elif field in TEXT_FIELDS and not isinstance(value, str):
            add("type", field, f"{field} must be a string")
        elif isinstance(value, str) and not value.strip():
            add("not_blank", field, f"{field} must not be empty or blank")
    if "ip_or_url" not in bad and not valid_address(profile["ip_or_url"]):
        add("format", "ip_or_url", "ip_or_url must be an IP address or a URL such as https://host.example/path")
    if "hostname" not in bad and not valid_hostname(profile["hostname"]):
        add("format", "hostname", "hostname must be a valid host name (letters, digits, hyphens and dots)")
    numbers = [f for f in OBJECTIVES if f not in bad]
    for item in field_violations(profile, numbers):
        bad.add(item["field"])
        found.append(item)
    if not bad.intersection(OBJECTIVES):
        item = downtime_violation(profile["rto_minutes"], profile["wrt_minutes"], profile["mtd_minutes"])
        if item:
            found.append(item)
    standards = profile.get("applicable_standards")
    if "applicable_standards" not in bad:
        if not isinstance(standards, list) or not standards:
            add("type", "applicable_standards", "applicable_standards must be a nonempty list")
        elif not all(isinstance(s, str) and s.strip() for s in standards):
            add("not_blank", "applicable_standards", "applicable_standards must contain only nonblank strings")
    # Everything else (identifier pattern, tier values, optional fields) comes from the schema.
    for error in STRICT.iter_errors(profile):
        field = str(error.path[0]) if error.path else "asset"
        if error.validator != "required" and field not in bad:
            add("schema", field, f"{field}: {error.message}")
    return found


def validate(profile, subject=None):
    """Return the profile, or raise. Pure recovery problems keep the BIA error message."""
    found = violations(profile)
    if not found:
        return profile
    if subject is None:
        subject = profile.get("asset_id") if isinstance(profile, dict) else None
        subject = subject if isinstance(subject, str) and subject.strip() else "asset"
    recovery_only = all(v.get("field") in OBJECTIVES for v in found)
    raise (RecoveryValidationError if recovery_only else AssetValidationError)(subject, found)


def host_key(profile):
    return str(profile.get("hostname", "")).strip().rstrip(".").casefold()


def address_key(profile):
    """The address as Red would reach it. Two services on one computer differ by their URL."""
    value = str(profile.get("ip_or_url", "")).strip()
    return str(ipaddress.ip_address(value)) if valid_ip(value) else value.rstrip("/").casefold()


def host_address(value):
    """The computer behind an address: ``http://172.16.10.10:3000`` and ``172.16.10.10`` are the same one."""
    value = str(value or "").strip()
    host = value if valid_ip(value) else (urlsplit(value).hostname or value)
    return str(ipaddress.ip_address(host)) if valid_ip(host) else host.rstrip("/").casefold()


UNIQUE_KEYS = {"hostname": host_key, "ip_or_url": address_key}


def duplicate_violations(profile, others, fields=("hostname", "ip_or_url")):
    """Within one list, a host name and an address each identify one asset. ``others`` maps asset_id to profile."""
    found = []
    for field, key_of in ((name, UNIQUE_KEYS[name]) for name in fields):
        key = key_of(profile)
        found += [violation("unique", field, f"{field} {profile[field]} already belongs to asset {asset_id}")
                  for asset_id, other in others.items()
                  if asset_id != profile.get("asset_id") and key and key_of(other) == key]
    return found


def all_services(profiles):
    """Different URLs on one computer are separate services, not one asset with two names."""
    urls = [address_key(p) for p in profiles]
    return all("://" in url for url in urls) and len(set(urls)) == len(urls)


def shared_addresses(profiles):
    """Assets of the registry that have one address: possibly one computer with two names. A person decides; nothing is merged."""
    groups = {}
    for asset_id, profile in profiles.items():
        groups.setdefault(host_address(profile.get("ip_or_url")), []).append(asset_id)
    return [{"ip_or_url": key, "assets": sorted(ids)}
            for key, ids in sorted(groups.items()) if key and len(ids) > 1
            and not all_services([profiles[i] for i in ids])]


def address_warnings(profiles, changed):
    return [f"{' and '.join(group['assets'])} have the same address {group['ip_or_url']}: one computer or two? "
            "Both are kept until the owner confirms" for group in shared_addresses(profiles) if set(group["assets"]) & set(changed)]


def upgrade_legacy(profile):
    """Documented compatibility for records that use the contract's ``ip`` field."""
    if isinstance(profile, dict) and "ip_or_url" not in profile and isinstance(profile.get("ip"), str):
        return {**profile, "ip_or_url": profile["ip"]}
    return profile
