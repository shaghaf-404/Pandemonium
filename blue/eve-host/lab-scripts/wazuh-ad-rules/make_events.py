"""make_events.py CA_DCSync_4662.evtx OUT : one JSON line per event, {"name", "want", "xml"}.
dcsync-real is the public sample's own record. The others are made up in the same layout."""
import json, re, sys
from Evtx.Evtx import Evtx
real = None
with Evtx(sys.argv[1]) as log:
    for r in log.records():
        x = r.xml()
        if ">4662<" in x and "1131f6a" in x.lower(): real = x; break
def native(x):
    """The same XML the way the Windows event API writes it: one line between tags, single quotes, no empty attributes."""
    x = re.sub(r"<\?xml.*?\?>", "", x).strip()
    x = re.sub(r'\s[A-Za-z]+=""', "", x); x = re.sub(r">\n<", "><", x)
    x = re.sub(r"<(\w+)((?: [^<>]*)?)></\1>", r"<\1\2/>", x)
    return re.sub(r'(\s[A-Za-z]+)="([^"]*)"', r"\1='\2'", x)
real = native(real)
def ev(eid, task, data):
    d = "".join(f'<Data Name="{k}">{v}</Data>' for k, v in data.items())
    return ('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing" Guid="{54849625-5478-4994-A5BA-3E3B0328C30D}"/>'
            f'<EventID>{eid}</EventID><Version>0</Version><Level>0</Level><Task>{task}</Task><Opcode>0</Opcode><Keywords>0x8020000000000000</Keywords><TimeCreated SystemTime="2026-12-25T18:00:00.000000000Z"/>'
            '<EventRecordID>1</EventRecordID><Correlation/><Execution ProcessID="600" ThreadID="700"/><Channel>Security</Channel><Computer>DC-01.pandemonium.lab</Computer><Security/></System>'
            f"<EventData>{d}</EventData></Event>")
def tgt(user, pre, enc): return ev(4768, 14339, {"TargetUserName": user, "TargetDomainName": "PANDEMONIUM", "TargetSid": "S-1-5-21-1-2-3-1105", "ServiceName": "krbtgt", "ServiceSid": "S-1-5-21-1-2-3-502",
    "TicketOptions": "0x40800010", "Status": "0x0", "TicketEncryptionType": enc, "PreAuthType": pre, "IpAddress": "::ffff:10.10.20.21", "IpPort": "50123", "CertIssuerName": "", "CertSerialNumber": "", "CertThumbprint": ""})
def ds(user, props): return ev(4662, 14080, {"SubjectUserSid": "S-1-5-21-1-2-3-1000", "SubjectUserName": user, "SubjectDomainName": "PANDEMONIUM", "SubjectLogonId": "0x3e7", "ObjectServer": "DS", "ObjectType": "%{19195a5b-6da0-11d0-afd3-00c04fd930c9}",
    "ObjectName": "%{00000000-0000-0000-0000-000000000001}", "OperationType": "Object Access", "HandleId": "0x0", "AccessList": "%%7688", "AccessMask": "0x100", "Properties": props})
GC = "%%7688\n\t\t{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}\n\t{19195a5b-6da0-11d0-afd3-00c04fd930c9}"
rows = [("dcsync-real", "100311", real), ("dcsync-get-changes-all", "100311", ds("svc-test", GC.replace("f6aa", "f6ad"))),
        ("replication-by-dc", "", ds("DC-01$", GC)), ("directory-read-other", "", ds("svc-test", "%%7688\n\t\t{bf967aba-0de6-11d0-a285-00aa003049e2}")),
        ("asrep-rc4", "100310", tgt("svc-test", "0", "0x17")), ("asrep-aes", "100310", tgt("svc-test", "0", "0x12")), ("normal-ticket", "", tgt("alice", "2", "0x12"))]
with open(sys.argv[2], "w", encoding="utf-8", newline="\n") as f:
    for n, w, x in rows: f.write(json.dumps({"name": n, "want": w, "xml": native(x)}) + "\n")
