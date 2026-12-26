# Pre-submission checklist (CNC 419)

Tick a line only when the evidence exists. Status per requirement: [traceability](../GRC_SRS_Traceability.md). Open gaps: [gap analysis](../GRC_Gap_Analysis.md).

## Report (handout 6A)

- [x] Full names of the three members in the report and the canvas
- [ ] The submitted PDFs are the copies with the three student IDs. The repository is public, so its copies leave the IDs out
- [ ] PDF built again from the Markdown file, 8 to 10 pages, every page read once
- [ ] No text in square brackets is left in the PDF
- [ ] Business model canvas: prices that the team agreed

## Video (handout 6B)

- [ ] Recorded by Alsafy Hamed Nagy, 3 to 5 minutes, spoken in English
- [ ] The label "Synthetic data. Red and Blue messages are sample files." is visible from the first second
- [ ] Watched once only to look for tokens, addresses and private data

## Repository (handout 6C)

- [ ] The reviewed changes are committed by the owner and merged through the team's normal review
- [ ] `git status` shows no token file, `.env`, database or `var/` content
- [ ] `python -m unittest discover -s grc/tests` on the submitted commit: 401 tests, OK
- [ ] A new clone starts with `bash grc/setup-demo.sh`, and the dashboard opens in the browser used for the demo

## Live presentation (handout section 7, 5 to 7 minutes)

- [ ] Every service runs from Docker Compose; EVE-NG holds only the network and the victim machines
- [ ] Shaghaf and Kareem confirmed the seven team assets and their addresses
- [ ] Both services send their token, or run the relay
- [ ] One rehearsal on the team's computers: profiles read, finding 201, incident 201, risk goes up and down
- [ ] A fallback is ready and announced as synthetic if a peer is offline: `python grc/tools/demo.py serve` data or the sample files
- [ ] An unseen regulation was uploaded on the demo server, and its waiting time is known
- [ ] A backup of the GRC volume exists
- [ ] Each member can explain any part of their own code

## Do not claim

- A live round over the team network, before it has happened
- That the framework summaries are official texts or that GRC gives legal advice
- That AI results are generally accurate, or that a local model costs nothing
- That VyOS is OPNsense, that WS-02 runs Windows, or that the IDS has received the mirrored traffic
