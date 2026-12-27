# Blue's Docker stack on the EVE-NG host

The course rule keeps EVE-NG for network devices and victim machines. These files run Blue's containers with Docker
on the EVE host, next to the lab and outside the topology. They reach the lab through two EVE clouds:

| Bridge | Cloud | Use |
|---|---|---|
| pnet9 | Cloud9 | SOC network. The host has 10.10.40.10/24, and Wazuh listens there |
| pnet8 | Cloud8 | CORE-SW's port mirror, for Suricata and Zeek |

## What has been run

On 25 December 2026 only the Wazuh manager and indexer and Suricata ran this way. SOAR ran on the Windows PC.

Since 26 December all of Blue runs there, also Zeek, the console, the watcher, Ollama and GRC, with the files in
[soc/](soc/README.md). [fedora/](fedora/README.md) has the scripts that start the whole lab on a Fedora laptop. The dashboard
has not been checked on the EVE host.

On 25 December the EVE VM had about 10 GB of memory. That was enough for five nodes and those containers.

These steps were done by hand there and are **not** in the scripts:

- Routes to the lab networks, needed after every EVE start:
  `for n in 10.10.20.0/24 10.10.30.0/24 10.10.99.0/24; do ip route replace $n via 10.10.40.1 dev pnet9; done`

Two more steps done by hand that day are now automatic: Suricata's `EXTERNAL_NET` is `any` in `eve.env`, and the Wazuh
container gives its `lab-*` shared folders to the right user. See `../docs/known-limits.md`.

## Steps

1. Give the EVE VM 12 GB of memory and turn on "Virtualize Intel VT-x/EPT". Start Windows without Hyper-V.
2. Copy the repo to `/opt/pandemonium` on the EVE host, then run as root:

   ```bash
   bash /opt/pandemonium/blue/eve-host/setup-eve-host.sh /opt/pandemonium
   ```

   It installs Docker if it is missing, sets `vm.max_map_count` for Wazuh, and gives pnet9 its address at every boot.
3. Start Blue:

   ```bash
   cd /opt/pandemonium/blue/eve-host
   bash blue-up.sh first-run    # once: .env, Wazuh certificates, a lead analyst, the LLM index
   bash blue-up.sh up           # later starts, with Ollama stopped
   bash blue-up.sh ollama-on    # only for LLM triage
   bash blue-up.sh status       # memory per container
   ```

   `first-run` copies `.env.example`. Change its example passwords first if anyone else can reach the host.
4. The console, dashboard, indexer and Wazuh API listen on the EVE host only. Open them through SSH:

   ```bash
   ssh -L 8766:127.0.0.1:8766 -L 8443:127.0.0.1:8443 root@<EVE address>
   ```

5. Lab machines send to 10.10.40.10: Wazuh agents to 1514 and 1515, device syslog to 514/udp.

`import-winserver.sh` turns a VirtualBox Windows Server disk (`.vdi`) into the EVE image for DC-01. No image is in the repo.

## Memory plan (12 GB EVE VM)

| Part | Memory |
|---|---|
| EVE host | about 0.8 GB |
| DC-01 | 2.5 GB |
| FW-CORE | 1.5 GB |
| CORE-SW and CTRL-BLUE | 1 GB each |
| WS-01 | 0.5 GB |
| Containers | capped in `docker-compose.eve.yml`; start only what the scenario needs |
