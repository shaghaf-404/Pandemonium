"""Map one raw sensor record to one :class:`BlueEvent`.

Three mappers, one per source Blue collects in Phase 1:

* :func:`map_suricata` for eve.json records,
* :func:`map_zeek` for Zeek log records (JSON or typed TSV),
* :func:`map_wazuh` for Wazuh alerts, from the indexer or alerts.json.

Wazuh also carries Suricata alerts and Zeek notices that it read from the
sensors' files. Those are unwrapped and mapped by the sensor's own mapper, so
a Suricata alert has the same fields whichever way it arrived; ``via`` says it
came through Wazuh, and its ``obs_key`` matches the direct copy so the
normalizer can drop the second one.

A mapper either returns a :class:`Mapped`, raises :class:`Skip` for a record
that is valid but not an event (for example Suricata stats), or raises
:class:`MappingError` for a record it cannot read; the normalizer counts all
three.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from ..events import BlueEvent, Endpoint, make_event_id
from . import categories as cats
from ._util import (MappingError, attack_stage, clean_ip, clean_port, get, iso, parse_time, proto_name,
                    run_id_from_header_block, run_id_in, severity_from_level, severity_from_suricata,
                    stage_from_header_block, technique, to_bool, to_float, to_int)

__all__ = ["Mapped", "Skip", "MappingError", "map_suricata", "map_zeek", "map_wazuh", "map_record"]


class Skip(Exception):
    """A well-formed record that is deliberately not turned into an event."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass
class Mapped:
    """A mapped event plus what the normalizer needs and the event does not keep."""

    event: BlueEvent
    event_time: datetime
    #: When the record reached the collector, if known (Wazuh's own timestamp).
    arrival: datetime | None = None
    #: When the observed activity ended (flow end), used for lateness.
    end_time: datetime | None = None
    #: Same value for the same observation however it reached us.
    obs_key: tuple | None = None
    #: Run id read off the traffic itself (header or user agent).
    header_run_id: str | None = None


def _details(**items: Any) -> dict[str, Any] | None:
    out = {}
    for k, v in items.items():
        if v is None or v == "" or v == []:
            continue
        if isinstance(v, (list, tuple)):
            v = [x for x in v if isinstance(x, (str, int, float, bool))][:20]
            if not v:
                continue
        elif not isinstance(v, (str, int, float, bool)):
            v = str(v)
        if isinstance(v, str) and len(v) > 2048:
            v = v[:2048]
        out[k] = v
    return out or None


def _flow_id(value: Any) -> str | None:
    """Suricata flow_id, also when Wazuh turned it into ``"866883958286163.000000"``."""
    if value is None or value == "":
        return None
    text = str(value).split(".", 1)[0].strip()
    return text if text.isdigit() else None


# --------------------------------------------------------------------------- Suricata

def map_suricata(record: dict[str, Any], raw_ref: str, *, via: str | None = None,
                 arrival: datetime | None = None, raw: dict[str, Any] | None = None) -> Mapped:
    etype = record.get("event_type")
    if not etype:
        raise MappingError("eve record without event_type")
    if etype in cats.SURICATA_SKIP_TYPES:
        raise Skip(f"suricata:{etype}")
    ts = parse_time(record.get("timestamp"))
    if ts is None:
        raise MappingError("eve record without timestamp")

    src = Endpoint(ip=clean_ip(record.get("src_ip")), port=clean_port(record.get("src_port")))
    dst = Endpoint(ip=clean_ip(record.get("dest_ip")), port=clean_port(record.get("dest_port")))
    flow_id = _flow_id(record.get("flow_id"))
    http = record.get("http") if isinstance(record.get("http"), dict) else {}

    kind, rule_id, rule_name, severity, mitre, message = "event", None, None, None, None, None
    network = None
    end_time = None
    if etype == "alert":
        alert = record.get("alert") or {}
        kind = "alert"
        sid = to_int(alert.get("signature_id"))
        rule_id = str(sid) if sid is not None else None
        rule_name = alert.get("signature")
        severity = severity_from_suricata(alert.get("severity"))
        category = cats.suricata_category(alert.get("category"), rule_name)
        meta = alert.get("metadata") or {}
        mitre = technique(meta.get("mitre_technique_id")) if isinstance(meta, dict) else None
        message = rule_name
    else:
        category = cats.SURICATA_EVENT_TYPES.get(etype, _slug(etype))
        if etype == "anomaly":
            anomaly = record.get("anomaly") or {}
            rule_name = anomaly.get("event") or anomaly.get("type")
            message = rule_name
    if etype in ("flow", "netflow"):
        flow = record.get(etype) or {}
        start, end = parse_time(flow.get("start")), parse_time(flow.get("end"))
        end_time = end
        duration = (end - start).total_seconds() if start and end else to_float(flow.get("age"))
        network = {
            "start": iso(start), "end": iso(end),
            "duration": max(duration, 0.0) if duration is not None else None,
            "bytes_out": to_int(flow.get("bytes_toserver", flow.get("bytes"))),
            "bytes_in": to_int(flow.get("bytes_toclient")),
            "packets_out": to_int(flow.get("pkts_toserver", flow.get("pkts"))),
            "packets_in": to_int(flow.get("pkts_toclient")),
            "state": flow.get("state"),
        }
        network = {k: v for k, v in network.items() if v is not None}

    details = None
    if http:
        details = _details(method=http.get("http_method"), host=http.get("hostname"), url=http.get("url"),
                           user_agent=http.get("http_user_agent"), status=to_int(http.get("status")),
                           content_type=http.get("http_content_type"))
        if message is None:
            message = " ".join(str(x) for x in (http.get("http_method"), http.get("hostname"), http.get("url")) if x)
    elif etype == "dns":
        dns = record.get("dns") or {}
        queries = dns.get("queries") or ([{"rrname": dns.get("rrname"), "rrtype": dns.get("rrtype")}]
                                         if dns.get("rrname") else [])
        answers = [a.get("rdata") for a in dns.get("answers") or [] if isinstance(a, dict)]
        details = _details(query=queries[0].get("rrname") if queries else None,
                           qtype=queries[0].get("rrtype") if queries else None,
                           rcode=dns.get("rcode"), answers=answers)
        message = details.get("query") if details else None
    elif etype == "tls":
        tls = record.get("tls") or {}
        details = _details(sni=tls.get("sni"), version=tls.get("version"), ja3=get(tls, "ja3.hash"),
                           subject=tls.get("subject"))
        message = tls.get("sni")
    elif etype == "fileinfo":
        fi = record.get("fileinfo") or {}
        details = _details(filename=fi.get("filename"), size=to_int(fi.get("size")), sha256=fi.get("sha256"),
                           magic=fi.get("magic"))
        message = fi.get("filename")
    elif etype == "ssh":
        ssh = record.get("ssh") or {}
        details = _details(client=get(ssh, "client.software_version"), server=get(ssh, "server.software_version"))

    header_run = stage = None
    for h in http.get("request_headers") or []:
        name = str(h.get("name", "")).lower() if isinstance(h, dict) else ""
        if name == "x-exercise-run-id" and header_run is None:
            header_run = run_id_in(h.get("value"))
        elif name == "x-attack-stage" and stage is None:
            stage = attack_stage(h.get("value"))
    stage = stage or stage_from_header_block(record.get("payload_printable"))
    header_run = (header_run or run_id_from_header_block(record.get("payload_printable"))
                  or run_id_in(http.get("http_user_agent")))

    event = BlueEvent(
        event_id=make_event_id(raw if raw is not None else record),
        timestamp=iso(ts), sensor="suricata", category=category, raw_ref=raw_ref,
        source=src, destination=dst, kind=kind, observer=record.get("host") or record.get("in_iface"),
        via=via, protocol=proto_name(record.get("proto")),
        app_protocol=record.get("app_proto") or (etype if etype in _APP_TYPES else None),
        community_id=record.get("community_id"), flow_ref=f"suricata:{flow_id}" if flow_id else None,
        severity=severity, rule_id=rule_id, rule_name=rule_name, message=message, network=network,
        details=details, mitre_technique=mitre,
    )
    if header_run:
        event.exercise_run_id, event.run_id_source = header_run, "header"
    event.attack_stage = stage
    flow_key = record.get("community_id") or (src.ip, src.port, dst.ip, dst.port)
    obs = ("suricata", etype, flow_key, rule_id, iso(ts), to_int(record.get("tx_id")))
    return Mapped(event, ts, arrival=arrival, end_time=end_time, obs_key=obs, header_run_id=header_run)


_APP_TYPES = {"http", "dns", "tls", "ssh", "smb", "ftp", "smtp", "rdp", "snmp", "sip", "dhcp", "krb5", "http2",
              "quic", "mqtt", "nfs", "tftp", "dcerpc", "pgsql", "mdns", "ike", "modbus", "dnp3"}


def _slug(text: str) -> str:
    out = "".join(c if c.isalnum() else "_" for c in str(text).lower()).strip("_")
    return out if out and out[0].isalpha() else f"x_{out}" if out else "unknown"


# --------------------------------------------------------------------------- Zeek

_ZEEK_NOTICE_MITRE = {
    "Scan::Port_Scan": "T1046", "Scan::Address_Scan": "T1046", "Scan::Random_Scan": "T1046",
    "Scan::ARP_Sweep": "T1018",
    "SSH::Password_Guessing": "T1110", "FTP::Bruteforcing": "T1110",
    "HTTP::SQL_Injection_Attacker": "T1190", "HTTP::SQL_Injection_Victim": "T1190",
    "Heartbleed::SSL_Heartbeat_Attack": "T1190", "SSH::Interesting_Hostname_Login": "T1021.004",
}


def map_zeek(record: dict[str, Any], raw_ref: str, *, via: str | None = None,
             arrival: datetime | None = None, raw: dict[str, Any] | None = None) -> Mapped:
    path = record.get("_path")
    if not path:
        raise MappingError("zeek record without _path")
    if path in cats.ZEEK_SKIP_PATHS:
        raise Skip(f"zeek:{path}")
    ts = parse_time(record.get("ts"))
    if ts is None:
        raise MappingError("zeek record without ts")

    orig_h = record.get("id.orig_h", get(record, "id.orig_h"))
    resp_h = record.get("id.resp_h", get(record, "id.resp_h"))
    orig_p = record.get("id.orig_p", get(record, "id.orig_p"))
    resp_p = record.get("id.resp_p", get(record, "id.resp_p"))
    if path == "notice":
        orig_h = orig_h or record.get("src")
        resp_h = resp_h or record.get("dst")
        orig_p = orig_p if orig_p is not None else record.get("p")
    elif path == "known_hosts":
        orig_h = record.get("host")
    elif path == "known_services":
        resp_h, resp_p = record.get("host"), record.get("port_num")
    elif path == "software":
        orig_h, orig_p = record.get("host"), record.get("host_p")
    src = Endpoint(ip=clean_ip(orig_h), port=clean_port(orig_p))
    dst = Endpoint(ip=clean_ip(resp_h), port=clean_port(resp_p))

    kind = "event"
    if path in cats.ZEEK_STATE_PATHS:
        kind = "state"
    elif path in cats.ZEEK_METRIC_PATHS:
        kind = "metric"
    category = cats.ZEEK_PATHS.get(path, _slug(path))
    rule_id = rule_name = severity = mitre = message = details = network = None
    end_time = None

    if path == "notice":
        note = record.get("note")
        category = cats.zeek_notice_category(note)
        kind = "metric" if category == "sensor_health" else "alert"
        rule_id = rule_name = note
        message = record.get("msg")
        mitre = _ZEEK_NOTICE_MITRE.get(note or "")
        severity = "low" if kind == "metric" else ("high" if category in ("brute_force", "exploit", "web_attack")
                                                    else "medium")
        details = _details(sub=record.get("sub"), n=to_int(record.get("n")))
    elif path == "weird":
        rule_name = record.get("name")
        message = rule_name
        details = _details(addl=record.get("addl"), notice=to_bool(record.get("notice")))
    elif path == "conn":
        duration = to_float(record.get("duration"))
        end_time = ts + timedelta(seconds=duration) if duration else ts
        network = {
            "start": iso(ts), "end": iso(end_time), "duration": duration,
            "bytes_out": to_int(record.get("orig_bytes")), "bytes_in": to_int(record.get("resp_bytes")),
            "packets_out": to_int(record.get("orig_pkts")), "packets_in": to_int(record.get("resp_pkts")),
            "state": record.get("conn_state"), "history": record.get("history"),
            "local_source": to_bool(record.get("local_orig")),
            "local_destination": to_bool(record.get("local_resp")),
        }
        network = {k: v for k, v in network.items() if v is not None}
    elif path == "http":
        details = _details(method=record.get("method"), host=record.get("host"), url=record.get("uri"),
                           user_agent=record.get("user_agent"), status=to_int(record.get("status_code")),
                           referrer=record.get("referrer"), request_body_len=to_int(record.get("request_body_len")))
        message = " ".join(str(x) for x in (record.get("method"), record.get("host"), record.get("uri")) if x) or None
        if record.get("username") not in (None, "", "-"):   # HTTP basic auth: the account the client tried
            dst.user = str(record["username"])[:64]
    elif path == "dns":
        details = _details(query=record.get("query"), qtype=record.get("qtype_name"),
                           rcode=record.get("rcode_name"), answers=record.get("answers"))
        message = record.get("query")
    elif path == "ssl":
        details = _details(sni=record.get("server_name"), version=record.get("version"),
                           established=to_bool(record.get("established")), ja3=record.get("ja3"))
        message = record.get("server_name")
    elif path == "files":
        details = _details(filename=record.get("filename"), mime_type=record.get("mime_type"),
                           sha256=record.get("sha256"), md5=record.get("md5"), size=to_int(record.get("seen_bytes")))
        message = record.get("filename") or record.get("mime_type")
    elif path == "ssh":
        details = _details(auth_success=to_bool(record.get("auth_success")),
                           auth_attempts=to_int(record.get("auth_attempts")), client=record.get("client"),
                           server=record.get("server"))
    elif path == "software":
        details = _details(name=record.get("name"), version=get(record, "version.major"),
                           unparsed=record.get("unparsed_version"))
        message = record.get("unparsed_version")

    run_id = record.get("exercise_run_id")
    run_id = run_id_in(run_id) if run_id else (run_id_in(record.get("user_agent")) if path == "http" else None)
    uid = record.get("uid")

    event = BlueEvent(
        event_id=make_event_id(raw if raw is not None else record),
        timestamp=iso(ts), sensor="zeek", category=category, raw_ref=raw_ref, source=src, destination=dst,
        kind=kind, observer=record.get("_sensor"), via=via,
        protocol=proto_name(record.get("proto")),
        app_protocol=_service(record.get("service")) if path == "conn" else (path if path in (
            "http", "dns", "ssh", "ftp", "smtp", "rdp", "kerberos", "ntlm", "dhcp", "sip", "snmp") else
            "tls" if path == "ssl" else None),
        community_id=record.get("community_id"), flow_ref=f"zeek:{uid}" if uid else None,
        severity=severity, rule_id=rule_id, rule_name=rule_name, message=message, network=network,
        details=details, mitre_technique=mitre,
    )
    if run_id:
        event.exercise_run_id, event.run_id_source = run_id, "header"
    event.attack_stage = attack_stage(record.get("attack_stage"))
    obs = ("zeek", path, iso(ts), uid, record.get("fuid"), record.get("note"), record.get("trans_depth"),
           record.get("trans_id"), record.get("name"), str(orig_h), str(resp_h))
    return Mapped(event, ts, arrival=arrival, end_time=end_time, obs_key=obs, header_run_id=run_id)


def _service(value: Any) -> str | None:
    if not value:
        return None
    if isinstance(value, list):
        value = ",".join(str(v) for v in value)
    return str(value).lower()


# --------------------------------------------------------------------------- Wazuh

#: Windows Security events that only a domain controller writes, so the
#: sensor is AD rather than a generic host agent.
AD_EVENT_IDS = {4768, 4769, 4770, 4771, 4776, 4662, 5136, 5137, 5141, 4728, 4729, 4732, 4733, 4756,
                4757, 4741, 4742, 4743, 4738, 4720, 4722, 4725, 4726, 4740, 4767}

_SRC_IP_KEYS = ("srcip", "src_ip", "win.eventdata.ipAddress", "win.eventdata.sourceAddress", "aws.sourceIPAddress")
_DST_IP_KEYS = ("dstip", "dst_ip", "win.eventdata.destinationIp", "win.eventdata.destAddress")
_SRC_PORT_KEYS = ("srcport", "src_port", "win.eventdata.ipPort", "win.eventdata.sourcePort")
_DST_PORT_KEYS = ("dstport", "dst_port", "win.eventdata.destinationPort", "win.eventdata.destPort")
_SRC_USER_KEYS = ("srcuser", "win.eventdata.subjectUserName", "audit.auid")
_DST_USER_KEYS = ("dstuser", "user", "win.eventdata.targetUserName", "audit.euid")


def _first(data: dict[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        v = get(data, key)
        if v not in (None, "", "-"):
            return v
    return None


def _lenient_ip(value: Any) -> str | None:
    try:
        return clean_ip(value)
    except MappingError:
        return None  # Windows writes "::1", "-" or host names here; not fatal for a host alert.


def _syslog_device(alert: dict[str, Any]) -> str | None:
    """Name of the device that sent a syslog line to the manager.

    Wazuh books such lines on itself and keeps only the sender's address, which
    is Docker's own gateway when the manager runs in a container. The device's
    name is in the syslog header. A file path as location is not syslog input.
    """
    if _lenient_ip(alert.get("location")) is None:
        return None
    return _str(get(alert, "predecoder.hostname"))


def _single_backslashes(value: Any) -> Any:
    """Undo the extra escaping in a live Windows field.

    Wazuh's eventchannel decoder escapes text once more than JSON needs, so
    ``"C:\\Windows"`` arrives as ``\\"C:\\\\Windows\\"`` and path rules miss it.
    Only a value that is escaped all the way through is touched: every run of
    backslashes has an even length or ends in an escaped quote. Normally written
    paths stay as they are. A lone pair at the start is read as a live pipe name
    (``\\\\PSEXESVC``), so a recorded bare server name loses one.
    """
    if not isinstance(value, str) or "\\" not in value:
        return value
    if any(len(run) % 2 and after != '"' for run, after in re.findall(r"(\\+)(.?)", value, re.S)):
        return value
    return re.sub(r'\\(["\\])', r"\1", value)


_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", '"': '"', "\\": "\\"}


def _live_eventdata(fields: dict[str, Any]) -> dict[str, Any]:
    """The Windows fields of one alert without the live decoder's extra escaping.

    A tab or line break in a value arrives as ``\\t`` or ``\\n``. In one field that
    can also be a normal path (``C:\\temp``), so the whole event decides: it is live
    when some path is doubled in the middle and no field holds a backslash the
    decoder could not have written. Otherwise each field is judged on its own.
    """
    texts = [v for v in fields.values() if isinstance(v, str)]
    odd = [after for v in texts for run, after in re.findall(r"(\\+)(.?)", v, re.S) if len(run) % 2]
    doubled = any(re.search(r"[^\s\\\"'=(,](?:\\\\)+(?!\\)", v) for v in texts)
    if doubled and any(a != '"' for a in odd) and all(a in _ESCAPES for a in odd):
        return {k: re.sub(r'\\(["\\bfnrt])', lambda m: _ESCAPES[m.group(1)], v) if isinstance(v, str) else v
                for k, v in fields.items()}
    return {k: _single_backslashes(v) for k, v in fields.items()}


def map_wazuh(alert: dict[str, Any], raw_ref: str) -> Mapped:
    if not isinstance(alert.get("rule"), dict):
        raise MappingError("wazuh alert without rule")
    arrival = parse_time(alert.get("timestamp") or alert.get("@timestamp"))
    if arrival is None:
        raise MappingError("wazuh alert without timestamp")
    data = alert.get("data") if isinstance(alert.get("data"), dict) else {}
    location = str(alert.get("location") or "")
    win = data.get("win")
    if isinstance(win, dict) and isinstance(win.get("eventdata"), dict):
        data = {**data, "win": {**win, "eventdata": _live_eventdata(win["eventdata"])}}

    # Sensor records Wazuh only relayed: map them with the sensor's own mapper.
    if data.get("event_type") and ("eve" in location or data.get("community_id") or data.get("flow_id")):
        mapped = map_suricata(data, raw_ref, via="wazuh", arrival=arrival, raw=alert)
        _apply_wazuh_rule(mapped.event, alert["rule"])
        return mapped
    if data.get("_path") and data.get("ts"):
        mapped = map_zeek(data, raw_ref, via="wazuh", arrival=arrival, raw=alert)
        _apply_wazuh_rule(mapped.event, alert["rule"])
        return mapped

    rule = alert["rule"]
    groups = rule.get("groups") or []
    decoder = str(get(alert, "decoder.name") or get(alert, "decoder.parent") or "").lower()
    agent = alert.get("agent") or {}
    event_ids = to_int(get(data, "win.system.eventID"))

    sensor = "wazuh"
    if "fortigate" in decoder or "fortigate" in groups:
        sensor = "fortigate"
    elif decoder in ("pf", "opnsense", "pfsense") or "opnsense" in groups or "pfsense" in groups:
        sensor = "opnsense"
    elif event_ids in AD_EVENT_IDS:
        sensor = "ad"

    src_ip = _lenient_ip(_first(data, _SRC_IP_KEYS))
    dst_ip = _lenient_ip(_first(data, _DST_IP_KEYS))
    agent_host = agent.get("name") if agent.get("id") not in (None, "000") else (
        _syslog_device(alert) or get(alert, "manager.name") or agent.get("name"))
    source = Endpoint(ip=src_ip, port=_lenient_port(_first(data, _SRC_PORT_KEYS)),
                      user=_str(_first(data, _SRC_USER_KEYS)))
    if dst_ip is not None:
        destination = Endpoint(ip=dst_ip, port=_lenient_port(_first(data, _DST_PORT_KEYS)),
                               user=_str(_first(data, _DST_USER_KEYS)))
    else:
        # A host alert is about the host the agent runs on.
        destination = Endpoint(ip=_lenient_ip(agent.get("ip")), host=agent_host,
                               port=_lenient_port(_first(data, _DST_PORT_KEYS)),
                               user=_str(_first(data, _DST_USER_KEYS)))

    present = {g.lower() for g in groups}
    kind = "state" if present & cats.WAZUH_STATE_GROUPS else "alert"
    mitre_ids = get(rule, "mitre.id") or rule.get("mitre_techniques")
    url = get(data, "url")
    event = BlueEvent(
        event_id=make_event_id(alert), timestamp=iso(arrival), sensor=sensor,
        category=cats.wazuh_category(groups), raw_ref=raw_ref, source=source, destination=destination,
        kind=kind, observer=agent_host, protocol=proto_name(data.get("protocol")) if data.get("protocol") else None,
        severity=severity_from_level(rule.get("level")), rule_id=str(rule.get("id")) if rule.get("id") else None,
        rule_name=rule.get("description"), message=rule.get("description"),
        mitre_technique=technique(mitre_ids),
        details=_details(url=url, event_code=event_ids, decoder=decoder or None, location=location or None,
                         action=data.get("action"), status=data.get("status"),
                         command=_command(data),
                         file=get(alert, "syscheck.path") or get(data, "audit.file.name"),
                         **_host_details(alert, data)),
    )
    run_id = run_id_in(data.get("exercise_run_id")) or run_id_from_header_block(alert.get("full_log"))
    if run_id:
        event.exercise_run_id, event.run_id_source = run_id, "header"
    event.attack_stage = attack_stage(data.get("attack_stage")) or stage_from_header_block(alert.get("full_log"))
    obs = ("wazuh", alert.get("id"), iso(arrival), str(rule.get("id")))
    # Host events carry no separate event time: the alert time is both.
    return Mapped(event, arrival, arrival=arrival, obs_key=obs, header_run_id=run_id)


#: Host fields the detection rules match on, as Wazuh decodes them: Windows
#: Security and Sysmon (eventchannel), auditd, syscheck (FIM) and JSON app
#: logs (the LLM prompt log on AI01, the web app log on WEB01).
_HOST_FIELDS = (
    ("service_name", ("win.eventdata.serviceName",)),
    ("ticket_encryption", ("win.eventdata.ticketEncryptionType",)),
    ("pre_auth_type", ("win.eventdata.preAuthType",)),
    ("logon_type", ("win.eventdata.logonType",)),
    ("status_code", ("win.eventdata.status", "win.eventdata.failureCode")),
    ("member", ("win.eventdata.memberName", "win.eventdata.memberSid")),
    ("properties", ("win.eventdata.properties",)),
    ("access_mask", ("win.eventdata.accessMask", "win.eventdata.grantedAccess")),
    ("image", ("win.eventdata.image", "win.eventdata.newProcessName", "win.eventdata.sourceImage", "audit.exe")),
    ("parent_image", ("win.eventdata.parentImage", "win.eventdata.parentProcessName")),
    ("target_image", ("win.eventdata.targetImage",)),
    ("task_name", ("win.eventdata.taskName",)),
    ("service_file", ("win.eventdata.imagePath", "win.eventdata.serviceFileName")),
    ("object_name", ("win.eventdata.objectName",)),
    ("pipe_name", ("win.eventdata.pipeName",)),
    ("share_name", ("win.eventdata.shareName",)),
    ("share_target", ("win.eventdata.relativeTargetName",)),
    ("script_block", ("win.eventdata.scriptBlockText",)),
    # Sysmon 12/13/14 registry and 19/20/21 WMI subscription events (persistence rules).
    ("target_object", ("win.eventdata.targetObject",)),
    ("reg_value", ("win.eventdata.details",)),
    ("wmi_operation", ("win.eventdata.operation",)),
    ("wmi_type", ("win.eventdata.type",)),
    ("wmi_name", ("win.eventdata.name", "win.eventdata.consumer", "win.eventdata.filter")),
    ("wmi_destination", ("win.eventdata.destination",)),
    ("wmi_query", ("win.eventdata.query",)),
    ("channel", ("win.system.channel",)),
    ("provider", ("win.system.providerName",)),
    ("audit_key", ("audit.key",)),
    ("syscall", ("audit.syscall",)),
    ("prompt", ("prompt", "llm.prompt")),
    ("response", ("response", "llm.response")),
    ("api_key", ("api_key", "headers.x-api-key", "http.request.headers.x-api-key")),
)


def _host_details(alert: dict[str, Any], data: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, keys in _HOST_FIELDS:
        value = _first(data, keys)
        if value is not None:
            out[name] = value
    if get(data, "audit.type") == "CONFIG_CHANGE":
        out.pop("audit_key", None)      # an audit rule was loaded or removed; nothing touched what it watches
    fim_event = get(alert, "syscheck.event")
    if fim_event:
        out["fim_event"] = fim_event
    return out


def _command(data: dict[str, Any]) -> str | None:
    """The command line: Windows, auditd's own field, sudo's COMMAND=, else auditd's execve argv."""
    cmd = get(data, "win.eventdata.commandLine") or get(data, "audit.command") or get(data, "command")
    argv = []
    for i in range(16):
        arg = get(data, f"audit.execve.a{i}")
        if arg is None:
            break
        argv.append(str(arg))
    if argv and (not cmd or len(" ".join(argv)) > len(str(cmd))):
        return " ".join(argv)
    return cmd


def _apply_wazuh_rule(event: BlueEvent, rule: dict[str, Any]) -> None:
    """Keep the sensor's own fields; take what Wazuh adds on top."""
    level_sev = severity_from_level(rule.get("level"))
    order = (None, "low", "medium", "high", "critical")
    if level_sev and order.index(level_sev) > order.index(event.severity):
        event.severity = level_sev
    if event.mitre_technique is None:
        event.mitre_technique = technique(get(rule, "mitre.id"))


def _lenient_port(value: Any) -> int | None:
    try:
        return clean_port(value)
    except MappingError:
        return None


def _str(value: Any) -> str | None:
    return None if value is None else str(value)


def map_record(sensor: str, record: dict[str, Any], raw_ref: str) -> Mapped:
    """Dispatch on the collector name: suricata, zeek or wazuh."""
    if not isinstance(record, dict):
        raise MappingError("record is not a JSON object")
    if sensor == "suricata":
        return map_suricata(record, raw_ref)
    if sensor == "zeek":
        return map_zeek(record, raw_ref)
    if sensor == "wazuh":
        return map_wazuh(record, raw_ref)
    raise MappingError(f"no mapper for {sensor!r}")
