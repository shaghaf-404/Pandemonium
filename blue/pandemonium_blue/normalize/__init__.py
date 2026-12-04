"""Map raw records to BlueEvent: schema validation, dedup, late events, run-id and asset enrichment (Phase 2).

    from pandemonium_blue.normalize import Normalizer, replay_dir_records
    norm = Normalizer(assets=AssetInventory.load("configs/assets/lab-assets.json"))
    for event in norm.run(replay_dir_records("var/offline/smoke")):
        ...
    assert norm.stats.accounted

See ``docs/normalize-label.md`` for the field mapping of each sensor.
"""
from .enrich import Asset, AssetInventory, RedStep, RunResolver, RunWindow, RunWindows, StepLog
from .mappers import Mapped, MappingError, Skip, map_record, map_suricata, map_wazuh, map_zeek
from .pipeline import (EventWriter, NormalizeStats, Normalizer, Reject, eve_records, read_events,
                       replay_dataset_id, replay_dir_records, wazuh_file_records, zeek_records)
from .validate import SchemaValidator, validate_event

__all__ = [
    "Asset", "AssetInventory", "RedStep", "RunResolver", "RunWindow", "RunWindows", "StepLog",
    "Mapped", "MappingError", "Skip", "map_record", "map_suricata", "map_wazuh", "map_zeek",
    "EventWriter", "NormalizeStats", "Normalizer", "Reject", "eve_records", "read_events",
    "replay_dataset_id", "replay_dir_records", "wazuh_file_records", "zeek_records",
    "SchemaValidator", "validate_event",
]
