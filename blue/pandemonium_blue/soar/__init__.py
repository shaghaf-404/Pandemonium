"""Human-approved containment (Phase 5): propose, approve, apply, verify, roll back.

One adapter per device (FortiGate, OPNsense, vIOS switch, AD, Wazuh, AI-01),
plus Docker-lab adapters that do the same for real on one PC. Every action
is dry-run by default, passes the guards in ``guards.py``, needs analyst
approval (two for critical assets), and leaves a hash-chained audit trail,
an evidence vault folder and a NIST SP 800-61r3 report.
"""
