#!/usr/bin/env bash
# Prepares throwaway targets for the integration tests: an SSH server on port
# 2222 with test accounts. Run as root on a disposable machine or CI runner.
set -euo pipefail
for user in krmanager krapp krself; do
  id "$user" >/dev/null 2>&1 || useradd --create-home --shell /bin/bash "$user"
done
printf 'krmanager:Manager-start-1\nkrapp:App-start-1\nkrself:Self-start-1\n' | chpasswd
echo 'krmanager ALL=(root) /usr/sbin/chpasswd' >/etc/sudoers.d/keyridian-test
chmod 440 /etc/sudoers.d/keyridian-test
dir=/tmp/keyridian-test-sshd
mkdir -p "$dir" /run/sshd
[ -f "$dir/host_key" ] || ssh-keygen -q -t ed25519 -N '' -f "$dir/host_key"
[ -f "$dir/pid" ] && kill "$(cat "$dir/pid")" 2>/dev/null || true
sleep 0.3
/usr/sbin/sshd -f /dev/null -p 2222 -h "$dir/host_key" -o PidFile="$dir/pid" -o UsePAM=yes \
  -o PasswordAuthentication=yes -o Subsystem="sftp internal-sftp" -o ListenAddress=127.0.0.1 -o MaxStartups=100 -E "$dir/log"
