# Small toolbox for the dev stack: creates the replay tap (a veth pair the
# sensors sniff) and replays pcaps onto it with tcpreplay.
FROM alpine:3.22

RUN apk add --no-cache tcpreplay iproute2 ethtool tcpdump bash coreutils

COPY tap.sh /usr/local/bin/tap.sh
RUN chmod +x /usr/local/bin/tap.sh

ENTRYPOINT ["/usr/local/bin/tap.sh"]
