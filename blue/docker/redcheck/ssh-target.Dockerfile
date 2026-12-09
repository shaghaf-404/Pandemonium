# A plain OpenSSH server with one weak lab account, so the SSH brute-force
# step has something real to talk to. Shares the web target's network
# namespace, like one server running both services. OpenSSH 9.8+ penalises
# sources that fail to log in (PerSourcePenalties); that is switched off so
# the brute force runs to the end and Blue sees all of it.
FROM alpine:3.22
RUN apk add --no-cache openssh \
 && ssh-keygen -A \
 && adduser -D labuser \
 && echo "labuser:sunshine" | chpasswd \
 && sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config \
 && echo "PerSourcePenalties no" >> /etc/ssh/sshd_config \
 && echo "MaxStartups 50" >> /etc/ssh/sshd_config \
 && echo "MaxAuthTries 10" >> /etc/ssh/sshd_config
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
