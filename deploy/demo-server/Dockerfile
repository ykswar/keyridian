# For trying out Keyridian only. The passwords are public, so never expose this container.
FROM alpine:3.22
RUN apk add --no-cache bash openssh-server shadow sudo \
 && ssh-keygen -A \
 && useradd -m -s /bin/bash manager && useradd -m -s /bin/bash appadmin \
 && printf 'manager:Manager-demo-1\nappadmin:App-demo-1\n' | chpasswd \
 && echo 'manager ALL=(root) /usr/sbin/chpasswd' > /etc/sudoers.d/manager \
 && chmod 440 /etc/sudoers.d/manager
CMD ["/usr/sbin/sshd", "-D", "-e"]
