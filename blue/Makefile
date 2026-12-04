# Shortcuts for Linux, macOS and CI. On Windows PowerShell run the
# `pandemonium-blue` commands directly (same names, see docs/telemetry.md).
.PHONY: install test test-fast up down status rules check replay replay-live smoke-pcaps normalize label

PCAP ?= var/pcaps/smoke.pcap

install:
	python -m pip install -e ".[dev]"

test:
	python -m pytest -q

# Unit and config tests only, no Docker needed.
test-fast:
	python -m pytest -q -m "not docker"

up:
	pandemonium-blue stack up

down:
	pandemonium-blue stack down

status:
	pandemonium-blue stack status

# Fetch ET Open rules into the suricata-rules volume (needs internet once).
rules:
	pandemonium-blue stack rules

# Phase 1 gate: replay a generated attack live and follow it into Wazuh.
check:
	pandemonium-blue stack check

smoke-pcaps:
	pandemonium-blue pcap synth smoke var/pcaps/smoke.pcap
	pandemonium-blue pcap synth benign var/pcaps/benign.pcap

# make replay PCAP=path/to/file.pcap   (offline, alerts also into Wazuh)
replay:
	pandemonium-blue replay offline $(PCAP) --ingest

# make replay-live PCAP=path/to/file.pcap
replay-live:
	pandemonium-blue replay live $(PCAP)

# Phase 2: make normalize RUN=var/offline/smoke ; make label RUN=var/offline/smoke STEPLOG=red-steps.jsonl
RUN ?= var/offline/smoke
OUT ?= var/normalized/$(notdir $(RUN))
STEPLOG ?=

normalize:
	pandemonium-blue normalize $(RUN) --out $(OUT) --strict

label:
	pandemonium-blue label $(OUT)/events.jsonl $(if $(STEPLOG),--steplog $(STEPLOG),--cic-schedule)
	pandemonium-blue correlate $(OUT)/labeled.jsonl

# Added in later phases: results, report-figures
