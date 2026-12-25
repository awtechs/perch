#!/bin/bash
# First installation only. Run from a reviewed checkout on a systemd host.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
cd "$(dirname "$0")"
[[ $EUID == 0 && $# -ge 1 && $# -le 2 && $1 =~ ^https://[a-z0-9.-]+$ ]] || {
    echo 'Usage: sudo bash deploy/install.sh https://perch.example.com [/usr/bin]' >&2
    exit 2
}
bin=${2:-/usr/bin}
[[ $bin =~ ^/[a-zA-Z0-9_./-]+$ && -x $bin/node && -x $bin/npm ]] || exit 2
python3 -c 'import sys; sys.exit(sys.version_info < (3,12))'
for path in /opt/perch /var/lib/perch{,-build} /etc/perch{,-updater}.env /etc/perch-deploy.json \
            /etc/systemd/system/perch{,-update}.service /etc/systemd/system/perch-update.timer \
            /usr/local/libexec/perch-{build,deploy,update} /usr/local/bin/perch; do
    if [[ -e $path || -L $path ]]; then
        echo "Existing path: $path. Inspect before installing." >&2
        exit 1
    fi
done
for account in perch perch-build; do
    if getent passwd "$account" >/dev/null || getent group "$account" >/dev/null; then
        echo "Existing account or group: $account" >&2
        exit 1
    fi
done
for account in perch perch-build; do
    useradd --system --user-group --no-create-home --home-dir "/var/lib/$account" --shell /usr/sbin/nologin "$account"
done
runuser -u perch -- "$bin/node" -e 'process.exit(Number(process.versions.node.split(".")[0] !== "24"))'
install -d -m 0700 -o perch -g perch /var/lib/perch
install -d -m 0711 /var/lib/perch-build
install -d -m 0755 /opt/perch
install -m 0755 -D perch /usr/local/bin/perch
install -m 0755 -D perch-build.sh /usr/local/libexec/perch-build
install -m 0755 perch-deploy.py /usr/local/libexec/perch-deploy
install -m 0755 perch-update.py /usr/local/libexec/perch-update
install -m 0644 perch-update.{service,timer} /etc/systemd/system/
sed "s@ExecStart=/usr/bin/node@ExecStart=$bin/node@" perch.service >/etc/systemd/system/perch.service
chmod 0644 /etc/systemd/system/perch.service
printf 'PERCH_REPOSITORY=awtechs/perch\nPERCH_NODE_BIN=%s\n' "$bin" >/etc/perch-updater.env
password=$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')
printf 'ADMIN_PASSWORD=%s\nPUBLIC_URL=%s\nDATA_DIR=/var/lib/perch\nHOST=127.0.0.1\nPORT=8787\nTRUST_PROXY=127.0.0.1\n' "$password" "$1" >/etc/perch.env
unset password
systemctl daemon-reload
/usr/local/bin/perch upgrade
systemctl enable perch.service
echo 'Perch is listening on loopback. Retrieve ADMIN_PASSWORD privately from /etc/perch.env.'
