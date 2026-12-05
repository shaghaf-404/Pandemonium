# Datasets

Blue does not build its own training dataset. ML uses public datasets, and lab
logs are used only for live detection. To keep features consistent, the
public datasets are replayed through **our own** Suricata and Zeek with the
same configs as the lab sensors, instead of using the CSVs that ship with
them.

| id | source | labels |
|----|--------|--------|
| `cic-ids2017` | [UNB CIC](https://www.unb.ca/cic/datasets/ids-2017.html) pcaps, or the faster [Hugging Face mirror](https://huggingface.co/datasets/bvsam/cic-ids-2017/tree/main/pcap) | corrected labels from [Liu, Engelen et al., CNS 2022](https://intrusion-detection.distrinet-research.be/CNS2022/) |
| `unsw-nb15` | [UNSW](https://research.unsw.edu.au/projects/unsw-nb15-dataset) pcaps | `UNSW-NB15_GT.csv` ground truth |

`manifest.json` lists the expected files, the `HOME_NET` for each dataset
(so Suricata rules and Zeek `local_orig` / `local_resp` see the right side as
internal) and the SHA-256 of each pcap once a teammate has verified one.

The UNB server sends each pcap as one slow stream (about 20 KB/s, no
resume), so an 8 GB day takes days. The Hugging Face mirror serves the same
files with resume and split downloads. It is unofficial: `manifest.json`
records each file's size and SHA-256, and `datasets check --hash` compares
them.

## Layout

Raw pcaps are large (CIC-IDS2017 is about 50 GB) and are never committed.
Put them under `BLUE_DATASETS_DIR` (default `blue/var/datasets`):

```
var/datasets/
  cic-ids2017/pcaps/Monday-WorkingHours.pcap ...
  unsw-nb15/pcaps/22-1-2015/1.pcap ...
```

## Commands

```powershell
pandemonium-blue datasets list
pandemonium-blue datasets check cic-ids2017            # finds files, prints sizes
pandemonium-blue datasets check cic-ids2017 --hash     # also SHA-256, compared to the manifest
pandemonium-blue datasets replay cic-ids2017 --day tuesday
```

`replay` runs every matching pcap through Suricata and Zeek offline (pcap
timestamps kept) into `var/offline/<dataset>/<day>/<file>/`, each with a
`replay.json` that records the pcap hash, the image versions and the hash of
every sensor config used. That record is what lets the ML results in the
report say exactly which sensor configuration produced the features.

Each pcap is read on its own, so a flow that crosses a file boundary is split
in two. This matters for UNSW-NB15, which is cut into many files.
