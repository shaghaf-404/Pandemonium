"""One category vocabulary across sensors.

Rules, ML features and the report all group by ``category``, so every sensor's
own taxonomy (Suricata classtypes, Wazuh rule groups, Zeek notice names and
log paths) is mapped onto the same short list here, in one place, with tests.
"""
from __future__ import annotations

from typing import Iterable

#: Categories an alert can have. Telemetry categories are the protocol names
#: below (flow, dns, http, ...).
ALERT_CATEGORIES = (
    "web_attack", "scan", "recon", "brute_force", "exploit", "malware", "c2", "dos",
    "credential_access", "privilege_escalation", "lateral_movement", "exfiltration",
    "policy", "suspicious", "protocol_anomaly", "phishing", "vulnerability",
    "auth_failure", "auth_success", "account_change", "fim", "process", "audit",
    "firewall", "config_assessment", "host_integrity", "sensor_health", "response",
    "honeytoken", "host",
)


# Suricata classification.config descriptions (what eve.json puts in alert.category).
SURICATA_CLASSTYPES = {
    "web application attack": "web_attack",
    "access to a potentially vulnerable web application": "web_attack",
    "detection of a network scan": "scan",
    "attempted information leak": "recon",
    "information leak": "recon",
    "decode of an rpc query": "recon",
    "device retrieving external ip address detected": "recon",
    "large scale information leak": "exfiltration",
    "attempted administrator privilege gain": "exploit",
    "attempted user privilege gain": "exploit",
    "successful administrator privilege gain": "privilege_escalation",
    "successful user privilege gain": "privilege_escalation",
    "unsuccessful user privilege gain": "exploit",
    "executable code was detected": "exploit",
    "exploit kit activity detected": "exploit",
    "misc attack": "exploit",
    "attempted denial of service": "dos",
    "denial of service": "dos",
    "detection of a denial of service attack": "dos",
    "a network trojan was detected": "malware",
    "targeted malicious activity was detected": "malware",
    "possibly unwanted program detected": "malware",
    "crypto currency mining activity detected": "malware",
    "malware command and control activity detected": "c2",
    "domain observed used for c2 detected": "c2",
    "successful credential theft detected": "credential_access",
    "attempted login with suspicious username": "brute_force",
    "potential corporate privacy violation": "policy",
    "inappropriate content was detected": "policy",
    "not suspicious traffic": "policy",
    "potentially bad traffic": "suspicious",
    "misc activity": "suspicious",
    "a suspicious filename was detected": "suspicious",
    "a suspicious string was detected": "suspicious",
    "a client was using an unusual port": "suspicious",
    "unknown traffic": "suspicious",
    "generic protocol command decode": "protocol_anomaly",
    "detection of a non-standard protocol or event": "protocol_anomaly",
    "social engineering attempt": "phishing",
}

# Keywords in a signature name, checked when the classtype says little.
_SIGNATURE_HINTS = (
    ("sql injection", "web_attack"), ("sqli", "web_attack"), ("xss", "web_attack"),
    ("cross site", "web_attack"), ("path traversal", "web_attack"), ("web_server", "web_attack"),
    ("web_specific_apps", "web_attack"), ("scan", "scan"), ("nmap", "scan"),
    ("brute", "brute_force"), ("patator", "brute_force"), ("password guess", "brute_force"),
    ("kerberoast", "credential_access"), ("mimikatz", "credential_access"),
    ("ddos", "dos"), (" dos ", "dos"), ("slowloris", "dos"), ("heartbleed", "exploit"),
    ("exploit", "exploit"), ("c2", "c2"), ("cnc", "c2"), ("botnet", "c2"),
    ("trojan", "malware"), ("malware", "malware"), ("exfil", "exfiltration"),
)

_WEAK_SURICATA = {"suspicious", "policy", "protocol_anomaly", None}


def suricata_category(classtype: str | None, signature: str | None = None) -> str:
    cat = SURICATA_CLASSTYPES.get((classtype or "").strip().lower())
    if cat in _WEAK_SURICATA and signature:
        hint = signature_hint(signature)
        if hint:
            return hint
    return cat or "suspicious"


def signature_hint(text: str) -> str | None:
    low = f" {text.lower()} "
    for needle, cat in _SIGNATURE_HINTS:
        if needle in low:
            return cat
    return None


# Wazuh rule groups, most specific first: the first group that maps wins.
WAZUH_GROUPS = (
    ("honeytoken", "honeytoken"),
    ("sql_injection", "web_attack"), ("xss", "web_attack"), ("web_scan", "scan"),
    ("attack", "web_attack"), ("accesslog", "http"),
    ("recon", "scan"), ("scan", "scan"),
    ("authentication_failures", "brute_force"), ("brute_force", "brute_force"),
    ("authentication_failed", "auth_failure"), ("win_authentication_failed", "auth_failure"),
    ("invalid_login", "auth_failure"),
    ("authentication_success", "auth_success"),
    ("group_changed", "account_change"), ("adduser", "account_change"),
    ("account_changed", "account_change"), ("policy_changed", "account_change"),
    ("privilege_escalation", "privilege_escalation"), ("sudo", "privilege_escalation"),
    ("exploit_attempt", "exploit"), ("exploit", "exploit"),
    ("rootcheck", "host_integrity"), ("rootkit", "host_integrity"),
    ("syscheck", "fim"), ("syscheck_file", "fim"),
    ("sca", "config_assessment"), ("vulnerability-detector", "vulnerability"),
    ("active_response", "response"), ("firewall", "firewall"), ("firewall_drop", "firewall"),
    ("sysmon", "process"), ("process_creation", "process"), ("audit", "audit"),
    ("sensor_health", "sensor_health"), ("ossec", "sensor_health"),
)

#: Groups whose alerts describe state or health rather than an attack.
WAZUH_STATE_GROUPS = {"sca", "ossec", "sensor_health", "vulnerability-detector", "rootcheck"}


def wazuh_category(groups: Iterable[str]) -> str:
    present = {g.lower() for g in groups or ()}
    for group, cat in WAZUH_GROUPS:
        if group in present:
            return cat
    return "host"


def zeek_notice_category(note: str | None) -> str:
    note = note or ""
    family = note.split("::", 1)[0]
    table = {
        "Scan": "scan",
        "CaptureLoss": "sensor_health",
        "PacketFilter": "sensor_health",
        "Weird": "protocol_anomaly",
        "Software": "vulnerability",
        "Signatures": "suspicious",
        "SSL": "protocol_anomaly",
        "Heartbleed": "exploit",
        "Intel": "c2",
    }
    if note in ("SSH::Password_Guessing", "FTP::Bruteforcing"):
        return "brute_force"
    if note.startswith("HTTP::SQL_Injection"):
        return "web_attack"
    if note == "SSH::Interesting_Hostname_Login" or note == "SSH::Login_By_Password_Guesser":
        return "lateral_movement"
    return table.get(family, "suspicious")


#: Zeek log path to telemetry category. Paths not listed keep their own name.
ZEEK_PATHS = {
    "conn": "flow", "dns": "dns", "http": "http", "ssl": "tls", "x509": "tls", "files": "file",
    "ssh": "ssh", "ftp": "ftp", "smtp": "smtp", "rdp": "rdp", "kerberos": "kerberos",
    "ntlm": "ntlm", "smb_files": "smb", "smb_mapping": "smb", "dce_rpc": "rpc", "dhcp": "dhcp",
    "snmp": "snmp", "sip": "sip", "mysql": "sql", "radius": "radius", "tunnel": "tunnel",
    "weird": "protocol_anomaly", "notice": "notice", "software": "software",
    "known_hosts": "inventory", "known_services": "inventory", "known_certs": "inventory",
    "capture_loss": "sensor_health", "stats": "sensor_health",
}

#: Zeek logs that are about the sensor or the network inventory, not traffic.
ZEEK_STATE_PATHS = {"software", "known_hosts", "known_services", "known_certs"}
ZEEK_METRIC_PATHS = {"capture_loss", "stats"}
ZEEK_SKIP_PATHS = {"loaded_scripts", "packet_filter", "reporter", "print", "broker", "cluster", "config"}

SURICATA_EVENT_TYPES = {
    "flow": "flow", "netflow": "flow", "http": "http", "dns": "dns", "tls": "tls",
    "fileinfo": "file", "ssh": "ssh", "smb": "smb", "krb5": "kerberos", "dhcp": "dhcp",
    "ftp": "ftp", "ftp_data": "ftp", "smtp": "smtp", "rdp": "rdp", "snmp": "snmp", "sip": "sip",
    "nfs": "nfs", "tftp": "tftp", "dcerpc": "rpc", "mqtt": "mqtt", "http2": "http", "quic": "tls",
    "ike": "ike", "modbus": "modbus", "dnp3": "dnp3", "pgsql": "sql", "mdns": "dns",
    "anomaly": "protocol_anomaly", "drop": "firewall",
}
SURICATA_SKIP_TYPES = {"stats"}
