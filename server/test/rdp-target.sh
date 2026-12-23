#!/usr/bin/env bash
# Prepares a throwaway RDP server (xrdp) on 127.0.0.1:3390 with a test account.
# Needs the packages xrdp, xorgxrdp and xterm. Run as root on a disposable machine.
# The tests also need guacd 1.6: TEST_GUACD=4822 npm test
set -euo pipefail
id krdesk >/dev/null 2>&1 || useradd --create-home --shell /bin/bash krdesk
echo 'krdesk:Desk-start-1' | chpasswd
echo 'exec xterm -geometry 120x40+0+0' >/home/krdesk/.xsession
chown krdesk: /home/krdesk/.xsession
install -m 644 "$(dirname "$0")/fake-guard.py" /usr/local/lib/keyridian-fake-guard.py
echo 'allowed_users=anybody' >/etc/X11/Xwrapper.config
systemctl stop xrdp xrdp-sesman 2>/dev/null || true
pkill -u krdesk || true
pkill -x xrdp || true
pkill -x xrdp-sesman || true
sleep 0.5
rm -f /var/run/xrdp/*.pid
sed -i 's|^port=3389$|port=tcp://127.0.0.1:3390|' /etc/xrdp/xrdp.ini
grep -q '^KRGUARD=' /etc/xrdp/xrdp.ini || sed -i 's/^\[Channels\]$/&\nKRGUARD=true/' /etc/xrdp/xrdp.ini
mkdir -p /var/run/xrdp
xrdp-sesman >/dev/null
xrdp >/dev/null
