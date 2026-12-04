"""Readers for raw telemetry (Phase 1).

Each reader yields ``(raw_ref, record)`` pairs: the raw record as the sensor
wrote it, plus a pointer back to where it came from (``file:line`` or an
indexer document id). Mapping to :class:`~pandemonium_blue.events.BlueEvent`
is the normalizer's job (Phase 2); keeping the raw record untouched here means
the stable ``event_id`` hash is taken over exactly what the sensor produced.
"""
from .eve import read_eve
from .zeek import read_zeek_log, read_zeek_dir
from .wazuh_indexer import WazuhIndexer

__all__ = ["read_eve", "read_zeek_log", "read_zeek_dir", "WazuhIndexer"]
