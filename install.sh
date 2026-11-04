#!/bin/sh
set -eu
test "$(id -u)" -eq 0
src=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
if [ "${1:-}" = '--fresh' ] && [ "$#" -eq 2 ]; then
    python3 "$src/bootstrap.py" "$2"
elif [ "$#" -ne 0 ]; then
    echo 'Usage: sudo sh install.sh --fresh PUBLIC_IPV4 (new dedicated VPS), or sudo sh install.sh (upgrade)' >&2
    exit 2
fi
test -f /etc/tastydns-bot/server.json || { echo 'Use --fresh PUBLIC_IPV4 on a dedicated fresh VPS first.' >&2; exit 1; }
backup=/root/tastydns-backup-bot-$(date -u +%Y%m%d%H%M%S)
mkdir -m 700 "$backup"
cp -a /etc/nginx/modules-enabled/99-tastydns-smartdns.conf /etc/bind/named.conf.local "$backup/"
cp -a /etc/bind/tastydns "$backup/"
iptables-save > "$backup/iptables.txt"
ip6tables-save > "$backup/ip6tables.txt"
getent passwd tastydns-bot >/dev/null || useradd --system --home-dir /var/lib/tastydns-bot --shell /usr/sbin/nologin tastydns-bot
install -d -m 755 /opt/tastydns-bot
install -d -o root -g tastydns-bot -m 750 /etc/tastydns-bot /var/lib/tastydns-monitor
install -d -o root -g root -m 700 /var/lib/tastydns-admin
install -d -o tastydns-bot -g tastydns-bot -m 700 /var/lib/tastydns-bot
for file in admin.py bot.py collector.py setup_bot.py README.md; do
    install -o root -g root -m 644 "$src/$file" "/opt/tastydns-bot/$file"
done
# Upgrade processes too: enable --now does not restart an already running bot.
if systemctl is-active --quiet tastydns-bot.service; then
    systemctl stop tastydns-bot.service
fi
install -m 755 "$src/egress.sh" /usr/local/sbin/tastydns-egress
cat > /usr/local/sbin/tastydns-admin <<'EOF'
#!/bin/sh
exec /usr/bin/python3 -I /opt/tastydns-bot/admin.py "$@"
EOF
cat > /usr/local/sbin/tastydns-bot-setup <<'EOF'
#!/bin/sh
cd /opt/tastydns-bot
exec /usr/bin/python3 /opt/tastydns-bot/setup_bot.py
EOF
chmod 755 /usr/local/sbin/tastydns-admin /usr/local/sbin/tastydns-bot-setup
cat > /etc/sudoers.d/tastydns-bot <<'EOF'
tastydns-bot ALL=(root) NOPASSWD: /usr/local/sbin/tastydns-admin list, /usr/local/sbin/tastydns-admin add *, /usr/local/sbin/tastydns-admin remove *
EOF
chmod 440 /etc/sudoers.d/tastydns-bot
visudo -cf /etc/sudoers.d/tastydns-bot
cat > /etc/systemd/system/tastydns-egress.service <<'EOF'
[Unit]
Description=TastyDNS nginx upstream destination guard
After=ufw.service network-pre.target
Before=nginx.service
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/tastydns-egress
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/tastydns-recover.service <<'EOF'
[Unit]
Description=Restore interrupted TastyDNS transaction before proxy and DNS startup
Before=nginx.service named.service
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/tastydns-admin recover-files
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
EOF
mkdir -p /etc/systemd/system/nginx.service.d /etc/systemd/system/named.service.d
cat > /etc/systemd/system/nginx.service.d/tastydns-egress.conf <<'EOF'
[Unit]
Requires=tastydns-egress.service tastydns-recover.service
After=tastydns-egress.service tastydns-recover.service
EOF
cat > /etc/systemd/system/named.service.d/tastydns-recover.conf <<'EOF'
[Unit]
Requires=tastydns-recover.service
After=tastydns-recover.service
EOF
cat > /etc/systemd/system/tastydns-collector.service <<'EOF'
[Unit]
Description=TastyDNS bounded local monitoring snapshot
After=nginx.service named.service
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /opt/tastydns-bot/collector.py
WorkingDirectory=/opt/tastydns-bot
Environment=PYTHONDONTWRITEBYTECODE=1
UMask=0027
MemoryMax=96M
CPUQuota=20%
TimeoutStartSec=50
ProtectSystem=strict
ReadWritePaths=/var/lib/tastydns-monitor
ProtectHome=read-only
PrivateTmp=yes
NoNewPrivileges=yes
EOF
cat > /etc/systemd/system/tastydns-collector.timer <<'EOF'
[Unit]
Description=TastyDNS metrics every minute
[Timer]
OnBootSec=45s
OnUnitActiveSec=60s
AccuracySec=5s
Persistent=true
[Install]
WantedBy=timers.target
EOF
cat > /etc/systemd/system/tastydns-bot.service <<'EOF'
[Unit]
Description=TastyDNS private Telegram operations bot
After=network-online.target tastydns-collector.service
Wants=network-online.target
[Service]
Type=simple
User=tastydns-bot
Group=tastydns-bot
WorkingDirectory=/opt/tastydns-bot
ExecStart=/usr/bin/python3 /opt/tastydns-bot/bot.py
Environment=PYTHONDONTWRITEBYTECODE=1
Environment=PYTHONUNBUFFERED=1
Restart=always
RestartSec=15
UMask=0077
MemoryMax=160M
CPUQuota=20%
TasksMax=32
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=full
ReadWritePaths=/etc/bind /etc/nginx/modules-enabled /etc/tastydns-bot
# sudo helper needs root capabilities; filesystem ownership is the privilege boundary.
[Install]
WantedBy=multi-user.target
EOF
# Existing nginx logrotate stanza owns /var/log/nginx/*.log; put custom log outside it
# only if a separate stanza is desired. Here add bounded hourly rotation to that stanza.
cp -a /etc/logrotate.d/nginx "$backup/logrotate-nginx"
python3 - <<'PY'
from pathlib import Path
p = Path('/etc/logrotate.d/nginx')
s = p.read_text()
if 'maxsize 10M' not in s:
    s = s.replace('daily', 'daily\n\tmaxsize 10M', 1)
p.write_text(s)
PY
cat > /etc/systemd/system/tastydns-logrotate.service <<'EOF'
[Unit]
Description=Bound TastyDNS nginx logs
[Service]
Type=oneshot
ExecStart=/usr/sbin/logrotate /etc/logrotate.conf
EOF
cat > /etc/systemd/system/tastydns-logrotate.timer <<'EOF'
[Timer]
OnCalendar=hourly
RandomizedDelaySec=120
Persistent=true
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now tastydns-egress.service tastydns-recover.service
/usr/local/sbin/tastydns-admin recover
/usr/local/sbin/tastydns-admin init
systemctl enable --now tastydns-collector.timer tastydns-logrotate.timer
systemctl start tastydns-collector.service
systemctl enable tastydns-bot.service
systemctl restart tastydns-bot.service
printf '\nBackup: %s\nSetup: tastydns-bot-setup\n' "$backup"
