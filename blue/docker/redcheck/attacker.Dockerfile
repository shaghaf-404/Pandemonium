# The tool classes Red drives through HexStrike, from Kali's own packages.
# Used only inside the isolated redcheck network (no route out).
FROM kalilinux/kali-rolling
# kali.download is Kali's own CDN; http.kali.org redirects to random mirrors
# that are sometimes unreachable.
RUN echo "deb http://kali.download/kali kali-rolling main contrib non-free non-free-firmware" > /etc/apt/sources.list \
 && rm -f /etc/apt/sources.list.d/* \
 && apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
      nmap nikto gobuster sqlmap hydra curl ca-certificates python3 \
 && rm -rf /var/lib/apt/lists/*
COPY wordlists /wordlists
WORKDIR /work
