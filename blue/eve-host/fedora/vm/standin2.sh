# Stand-in web server 10.10.30.50 on the DOCKER-APP cloud (pnet7), new drawing. Temporary: everything is removed when this ends.
clean(){ kill $W 2>/dev/null; ip netns del pandweb 2>/dev/null; ip link del pandv2 2>/dev/null; rm -rf /tmp/pandweb /tmp/pandweb.py; }; trap clean EXIT; trap 'exit 0' TERM HUP INT
ip netns add pandweb; ip link add pandv2 type veth peer name pandv3; ip link set pandv3 address 02:50:4e:00:30:50; ip link set pandv3 netns pandweb; ip link set pandv2 master pnet7 up
V="ip netns exec pandweb"; $V ethtool -K pandv3 tx off gso off tso off >/dev/null 2>&1; $V ip link set lo up; $V ip addr add 10.10.30.50/24 dev pandv3; $V ip link set pandv3 up; $V ip route add default via 10.10.30.1
mkdir -p /tmp/pandweb; echo '<h1>lab web server</h1>' > /tmp/pandweb/index.html
cat > /tmp/pandweb.py <<'Q'
import http.server,socketserver,os
os.chdir("/tmp/pandweb")
class S(socketserver.ThreadingTCPServer): allow_reuse_address=True
S(("10.10.30.50",80),http.server.SimpleHTTPRequestHandler).serve_forever()
Q
$V python3 -u /tmp/pandweb.py >/root/pandemonium-import/pandweb.log 2>&1 & W=$!
sleep 3; $V ping -c2 -W1 10.10.30.1 | tail -2; echo "stand-in web server 10.10.30.50 up $(date -u +%T)"
end=$((SECONDS+14000)); while [ $SECONDS -lt $end ] && kill -0 $W 2>/dev/null; do sleep 5; echo -n . ; done; echo "stopped $(date -u +%T)"
