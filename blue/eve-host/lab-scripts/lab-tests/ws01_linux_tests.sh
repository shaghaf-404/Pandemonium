#!/bin/bash
# Harmless, self-cleaning detection tests for WS-01 (EVE lab only, SRS M05-03). Run as labuser over one SSH session.
# Prints one line per test: TEST<TAB>id<TAB>start UTC<TAB>end UTC<TAB>what. Needs the lab web server 10.10.30.50 for "outbound".
WEB=10.10.30.50; ME=${ME:-10.10.20.21}; P=/srv/pii/pandemo-test
if [ "$PANDEMO_DRY" != 1 ]; then
  [ "$(hostname)" = ws-01 ] && ip -4 addr show | grep -q "$ME/" || { echo "STOP: this is not WS-01"; exit 1; }
fi
now(){ date -u +%Y-%m-%dT%H:%M:%S.%3NZ; }
madepii=; madecron=; madessh=
clean(){
  sudo rm -f /etc/cron.d/pandemo-test /etc/systemd/system/pandemo-test.service /tmp/pandemo-suid /tmp/pandemo-test.tgz /var/log/pandemo-test.log
  rm -f ~/.ssh/authorized_keys2.pandemo-new; [ -n "$madessh" ] && rm -f ~/.ssh/authorized_keys2
  sudo rm -rf "$P"; [ -n "$madepii" ] && sudo rmdir /srv/pii; [ -n "$madecron" ] && sudo rmdir /etc/cron.d
  [ -n "$madepii$madecron" ] && sudo auditctl -R /etc/audit/rules.d/pandemonium.rules >/dev/null 2>&1
  local left; left=$(sudo find /etc/cron.d /etc/systemd/system /tmp /var/log /srv -name '*pandemo*' 2>/dev/null | wc -l); echo "LEFT $left test files, $(now)"
}
trap clean EXIT; trap 'exit 1' INT TERM HUP
# Blue's file watches only work on folders that exist when the audit rules load, so the folders come first.
[ -d /srv/pii ] || { sudo mkdir -p /srv/pii && madepii=1; }; [ -d /etc/cron.d ] || { sudo mkdir -p /etc/cron.d && madecron=1; }
echo "PREP created: ${madepii:+/srv/pii }${madecron:+/etc/cron.d }"
sudo auditctl -R /etc/audit/rules.d/pandemonium.rules >/dev/null 2>&1; echo "PREP audit rules loaded: $(sudo auditctl -l | wc -l)"
sudo mkdir -p "$P"; for i in $(seq -w 1 60); do echo "made-up,person-$i,not real"; done | sudo tee "$P/all.csv" >/dev/null
for i in $(seq -w 1 60); do sudo cp "$P/all.csv" "$P/file-$i.csv"; done; sudo chmod -R a+rX /srv/pii
echo "PREP done $(now)"; sleep ${GAP:-20}
t(){ local id=$1 what=$2 s e; shift 2; s=$(now); "$@" >/tmp/.pandemo-out 2>&1; local rc=$?; e=$(now); printf 'TEST\t%s\t%s\t%s\t%s (exit %s)\n' "$id" "$s" "$e" "$what" "$rc"; sleep ${GAP:-20}; }
sudo_shell(){ sudo -n bash -c true; }
cron(){ echo '# pandemonium harmless test, no job' | sudo tee /etc/cron.d/pandemo-test; sleep 1; sudo rm -f /etc/cron.d/pandemo-test; }
unit(){ printf '[Unit]\nDescription=Pandemonium harmless test\n[Service]\nExecStart=/bin/true\n' | sudo tee /etc/systemd/system/pandemo-test.service; sleep 1; sudo rm -f /etc/systemd/system/pandemo-test.service; }
# only a comment line, never a key; an existing file is left alone
sshkey(){ mkdir -p ~/.ssh; [ -e ~/.ssh/authorized_keys2 ] && return 3; madessh=1; echo '# pandemonium harmless test, not a key' > ~/.ssh/authorized_keys2; sleep 1; rm -f ~/.ssh/authorized_keys2; }
suid(){ sudo cp /bin/true /tmp/pandemo-suid && sudo chmod u+s /tmp/pandemo-suid; sleep 1; sudo rm -f /tmp/pandemo-suid; }
outbound(){ timeout 5 bash -c "exec 3<>/dev/tcp/$WEB/80 && printf 'GET / HTTP/1.0\r\n\r\n' >&3 && head -1 <&3"; }
pii(){ for f in "$P"/file-*.csv; do cat "$f" >/dev/null; done; }
archive(){ sudo tar czf /tmp/pandemo-test.tgz "$P"; sudo rm -f /tmp/pandemo-test.tgz; }
logs(){ echo test | sudo tee /var/log/pandemo-test.log; sudo truncate -s 0 /var/log/pandemo-test.log; sudo rm -f /var/log/pandemo-test.log; }
# 9 tries, 11 s apart: OpenSSH 10 slows a source that fails faster, and Blue's rule needs 8 within two minutes
sshfail(){ for i in 1 2 3 4 5 6 7 8 9; do timeout 8 ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 pandemo-nobody@$ME true; sleep ${SSHGAP:-11}; done; true; }
t quiet      "nothing at all, a control window" sleep ${GAP:-20}
t sudo       "sudo opens a root shell" sudo_shell
t cron       "a comment-only file in /etc/cron.d" cron
t systemd    "a unit file that runs /bin/true, never started" unit
t sshkey     "a comment line in labuser's authorized_keys2" sshkey
t suid       "SUID bit on a copy of /bin/true in /tmp" suid
t outbound   "bash opens a connection to the lab web server" outbound
t pii        "60 made-up files read by one user" pii
t archive    "the made-up files packed into /tmp" archive
t logs       "a test log truncated and removed in /var/log" logs
t sshfail    "9 failed SSH sign-ins from one address" sshfail
rm -f /tmp/.pandemo-out
