#!/bin/sh
# Start one lab node: route the lab ranges through the firewall leg on this
# node's network, then run its role.
#   node-init <role> <gateway>
set -eu
role=${1:?role}
gw=${2:-}
# no way out of the lab: drop Docker's default route on every node
ip route del default 2>/dev/null || true
if [ -n "$gw" ]; then
    ip route replace 172.30.0.0/16 via "$gw"
fi
case "$role" in
  fw)
    exec /usr/local/bin/fw-init ;;
  web)
    # python's server logs every request line with the client address: S1 evidence
    mkdir -p /www && echo "<h1>WEB-01</h1>" > /www/index.html
    exec python3 -u -m http.server 80 --directory /www ;;
  soc)
    mkdir -p /www && echo "SOC-01" > /www/index.html
    exec busybox-extras httpd -f -p 80 -h /www ;;
  ai)
    exec python3 -u /opt/ai01.py ;;
  ws)
    # host sensor: make this host track its own connections (read with conntrack -L)
    iptables -w -A OUTPUT -m conntrack --ctstate NEW -j ACCEPT
    # a stand-in implant: the process the kill playbook must end
    # double fork: docker-init adopts and reaps it once it is killed
    ( /usr/local/bin/beacon & )
    exec sleep infinity ;;
  dc)
    for u in jdoe asmith svc-web; do
        id "$u" >/dev/null 2>&1 || adduser -D -s /bin/sh "$u"
        echo "$u:${SOARLAB_USER_PASSWORD:?}" | chpasswd
    done
    sed -i 's/^#*PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
    # log every failed logon (the spray is the evidence) and do not let sshd's
    # own penalty box hide the spray from the detector
    echo "LogLevel VERBOSE" >> /etc/ssh/sshd_config
    echo "PerSourcePenalties no" >> /etc/ssh/sshd_config
    exec /usr/sbin/sshd -D -e ;;
  attacker)
    exec sleep infinity ;;
  *)
    echo "unknown role $role" >&2; exit 2 ;;
esac
