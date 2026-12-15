# One small image for every node of the containment lab: firewall, attacker,
# web, AI-01, workstations, directory host and SOC box.
FROM alpine:3.22

RUN apk add --no-cache iptables iproute2 curl netcat-openbsd python3 openssh-server openssh-client \
        sshpass shadow procps busybox-extras conntrack-tools \
    && ssh-keygen -A

COPY docker/soarlab/node-init.sh /usr/local/bin/node-init
COPY docker/soarlab/fw-init.sh /usr/local/bin/fw-init
COPY docker/soarlab/ai01.py /opt/ai01.py
COPY configs/wazuh/active-response/pandemo-contain.sh /usr/local/bin/pandemo-contain
COPY docker/soarlab/beacon.sh /usr/local/bin/beacon
RUN chmod +x /usr/local/bin/node-init /usr/local/bin/fw-init /usr/local/bin/pandemo-contain /usr/local/bin/beacon

ENTRYPOINT ["/usr/local/bin/node-init"]
