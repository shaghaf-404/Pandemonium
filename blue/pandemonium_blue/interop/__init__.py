"""Blue's links to the other two subsystems (SRS module M01).

* :mod:`.grc`: GRC's REST API. Blue reads asset profiles (API-01) and sends
  incidents with MTTD/MTTC/MTTR (API-04), with a cache and a replay queue so a
  GRC outage never loses an incident.
* :mod:`.retest`: re-runs a Red finding's proof of concept after containment
  to check the virtual patch (M07-04).
"""
