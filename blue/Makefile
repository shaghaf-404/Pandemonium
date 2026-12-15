# Shortcuts for Linux, macOS and CI. On Windows PowerShell run the
# `pandemonium-blue` commands directly (same names, see docs/telemetry.md).
.PHONY: install install-ml test test-fast up down status rules check replay replay-live smoke-pcaps normalize label detect rule-tests results deception triage-setup triage soar-lab drill soar-ui soar-results

PCAP ?= var/pcaps/smoke.pcap

install:
	python -m pip install -e ".[dev]"

# Phase 3 ML layer (numpy, scikit-learn, xgboost, shap, matplotlib).
install-ml:
	python -m pip install -e ".[dev,ml]"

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

# Phase 3: make detect OUT=var/normalized/unsw-0122 ; make rule-tests ; make results
detect:
	pandemonium-blue detect $(OUT)/labeled.jsonl

rule-tests:
	pandemonium-blue rules test

# Rules, features, training, evaluation, SHAP and every experiments/ table.
# Needs var/normalized/{cic-friday,unsw-0122}/labeled.jsonl (docs/detection.md).
results:
	pandemonium-blue results

deception:
	pandemonium-blue deception render

# Added in later phases: report-figures

# Phase 4: local LLM triage (Ollama, ATT&CK RAG, citation validator) and E6.
triage-setup:
	pandemonium-blue triage setup

triage:
	pandemonium-blue triage bundle
	python -u -m pandemonium_blue triage run
	python -u -m pandemonium_blue triage run --mode free
	python -u -m pandemonium_blue triage run --inject
	pandemonium-blue triage eval

# Phase 5: SOAR. Containment lab in Docker, drills of all six playbooks, the
# approval UI, and the results pages (P5 and E7).
soar-lab:
	pandemonium-blue soar lab up

drill:
	pandemonium-blue soar drill

soar-ui:
	pandemonium-blue soar serve

soar-results:
	pandemonium-blue soar abuse --live
	pandemonium-blue soar results
