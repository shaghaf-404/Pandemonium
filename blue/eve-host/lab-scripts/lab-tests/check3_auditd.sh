# On WS-01, new rules file on standard input. Loads it into the kernel only, then loads the installed rules again. No file under /etc changes.
[ -d /srv/pii ] && echo "NOTE: /srv/pii exists, so this doesn't prove the fix" || echo "/srv/pii is missing: good for this check"
F=$(mktemp /dev/shm/r.XXXX); cat > $F; echo "rules now: $(sudo auditctl -l | wc -l)"
sudo auditctl -R $F > $F.out 2>&1; echo "new file: exit $?, rules loaded: $(sudo auditctl -l | wc -l), wanted: $(grep -cE '^-(w|a)' $F)"; grep -i error $F.out
sudo augenrules --load > /dev/null 2>&1; echo "installed rules back: exit $?, rules: $(sudo auditctl -l | wc -l)"; rm -f -- "$F" "$F.out"
