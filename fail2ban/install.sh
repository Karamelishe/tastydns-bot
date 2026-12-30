#!/bin/sh
# Optional SSH protection for a dedicated Ubuntu host. Run after install.sh.
set -eu
test "$(id -u)" -eq 0 || { echo 'Run as root.' >&2; exit 1; }
cd "$(dirname "$0")"
port=${1:-}
case "$port" in ''|0*|*[!0-9]*) echo 'Usage: sudo sh fail2ban/install.sh SSH_PORT' >&2; exit 2;; esac
test "$#" -eq 1 && test "$port" -le 65535 || exit 2
test -f /opt/tastydns-bot/bot.py
id tastydns-bot >/dev/null
systemctl is-active --quiet fail2ban
command -v nft >/dev/null
visudo -cf tastydns-unban-sudo
if ! ss -H -ltnp "sport = :$port" | grep -q '"sshd"' &&
   ! (systemctl is-active --quiet ssh.socket && systemctl show ssh.socket -p Listen --value | grep -Fq ":$port (Stream)"); then
    echo 'Check the local SSH listening port with sudo ss -ltnp.' >&2
    exit 1
fi

umask 077
backup=$(mktemp -d /root/tastydns-ssh-backup.XXXXXXXX)
echo "Backup: $backup"
jail=/etc/fail2ban/jail.d/90-tastydns-sshd.local
history=/etc/fail2ban/fail2ban.d/90-tastydns-history.local
filter=/etc/fail2ban/filter.d/tastydns-invalid-user.conf
helper=/usr/local/sbin/tastydns-unban
sudo_rule=/etc/sudoers.d/tastydns-unban
sed "s/@SSH_PORT@/$port/g" 90-tastydns-sshd.local.in > "$backup/rendered"
for path in "$jail" "$history" "$filter" "$helper" "$sudo_rule"; do
    if test -L "$path"; then echo "Refusing symlink $path" >&2; exit 1; fi
    if test -e "$path"; then cp -p "$path" "$backup/${path##*/}"; fi
done

rollback() {
    trap - EXIT HUP INT TERM
    set +e
    for path in "$jail" "$history" "$filter" "$helper" "$sudo_rule"; do
        if test -f "$backup/${path##*/}"; then
            cp -p "$backup/${path##*/}" "$path"
        else
            rm -f -- "$path"
        fi
    done
    fail2ban-client reload
    exit 1
}
trap rollback EXIT HUP INT TERM
install -m 644 "$backup/rendered" "$jail"
install -m 644 90-tastydns-history.local "$history"
install -m 644 tastydns-invalid-user.conf "$filter"
fail2ban-client -t
install -m 755 tastydns-unban "$helper"
install -m 440 tastydns-unban-sudo "$sudo_rule"
visudo -cq
fail2ban-client reload
fail2ban-client status sshd
fail2ban-client status sshd-invalid-user
trap - EXIT HUP INT TERM
systemctl start tastydns-collector.service
