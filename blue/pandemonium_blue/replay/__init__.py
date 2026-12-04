"""Replay pcaps through Blue's Suricata and Zeek (Phase 1).

``offline`` reads a pcap from disk with the sensors' own configs, for public
datasets and CI. ``live`` writes it onto the replay tap the running sensors
sniff, so it travels the full path into Wazuh. See docs/telemetry.md.
"""
from .runner import Replayer, ReplayResult

__all__ = ["Replayer", "ReplayResult"]
