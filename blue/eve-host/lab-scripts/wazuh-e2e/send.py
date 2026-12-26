"""Runs in the throwaway manager: hands each event to analysisd the way the Windows agent does (EventChannel, raw XML)."""
import json, socket, time
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); s.connect("/var/ossec/queue/sockets/queue")
for l in open("/t/events.jsonl", encoding="utf-8"):
    e = json.loads(l); s.send(("f:EventChannel:" + json.dumps({"Message": "test " + e["name"], "Event": e["xml"]})).encode()); time.sleep(0.05)
