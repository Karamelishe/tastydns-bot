"""Initialize the proxy on a fresh dedicated Ubuntu VPS. Refuse existing workloads."""
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time


def run(args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=30).stdout


def main():
    if os.geteuid() != 0 or len(sys.argv) != 2:
        raise SystemExit('Usage: sudo python3 bootstrap.py PUBLIC_IPV4')
    address = str(ipaddress.IPv4Address(sys.argv[1]))
    if not ipaddress.ip_address(address).is_global:
        raise SystemExit('Use the public IPv4 assigned to this VPS, not an example/private address')
    for tool in ('nginx', 'named-checkconf', 'dig', 'iptables', 'ip6tables', 'systemctl', 'sudo', 'logrotate'):
        if not shutil.which(tool):
            raise SystemExit(f'Install prerequisite first: {tool}')
    local = json.loads(run(['ip', '-j', '-4', 'address', 'show']))
    addresses = {a['local'] for item in local for a in item.get('addr_info', [])}
    if address not in addresses:
        raise SystemExit('IPv4 must be assigned directly to this host; NAT setups need manual adaptation')
    config = Path('/etc/tastydns-bot')
    nginx = Path('/etc/nginx/modules-enabled/99-tastydns-smartdns.conf')
    bind = Path('/etc/bind/named.conf.local')
    options = Path('/etc/bind/named.conf.options')
    if config.exists() or nginx.exists():
        raise SystemExit('Existing TastyDNS configuration found. Use install.sh without --fresh for upgrades.')
    if not bind.exists() or not options.exists() or not Path('/etc/nginx/modules-enabled/50-mod-stream.conf').exists():
        raise SystemExit('Ubuntu nginx + libnginx-mod-stream + bind9 layout required')
    if run(['ss', '-Hln', 'sport = :443']).strip():
        raise SystemExit('Port 443 already in use; do not install over an existing web server')
    if any(p.name != 'default' for p in Path('/etc/nginx/sites-enabled').iterdir()) or list(Path('/etc/nginx/conf.d').glob('*.conf')):
        raise SystemExit('Existing Nginx virtual hosts found; use a dedicated VPS')
    active_bind = re.sub(r'//[^\n]*|/\*.*?\*/', '', bind.read_text(), flags=re.S).strip()
    if active_bind:
        raise SystemExit('named.conf.local is not empty; automatic overwrite refused')
    # Refuse unexpected HTTP/stream listeners even when they live outside conventional directories.
    dump = run(['nginx', '-T'])
    if re.search(r'\bstream\s*\{', dump):
        raise SystemExit('Existing stream configuration found; automatic migration refused')
    backup = Path('/root') / ('tastydns-bootstrap-' + time.strftime('%Y%m%d%H%M%S', time.gmtime()))
    backup.mkdir(mode=0o700)
    shutil.copy2(bind, backup / bind.name)
    shutil.copy2(options, backup / options.name)
    default = Path('/etc/nginx/sites-enabled/default')
    old_default = os.readlink(default) if default.is_symlink() else None
    if default.exists() and not default.is_symlink():
        raise SystemExit('Default site must be the packaged symlink')
    # Restrict public DNS before any subsequent service activation.
    config.mkdir(mode=0o755)
    (config / 'server.json').write_text(json.dumps({'proxy_ipv4': address}, indent=2) + '\n')
    os.chmod(config / 'server.json', 0o644)
    import admin
    try:
        admin.SERVER = address
        admin.PROXY_IP = address
        Path('/etc/bind/tastydns').mkdir(exist_ok=True, mode=0o755)
        if old_default:
            default.unlink()
            (backup / 'default-symlink.txt').write_text(old_default)
        admin.atomic(bind, '')
        admin.atomic(options, '''options {
    directory "/var/cache/bind";
    listen-on { 127.0.0.1; };
    listen-on-v6 { none; };
    recursion no;
    allow-recursion { none; };
    allow-query-cache { none; };
    allow-query { 127.0.0.1; };
    minimal-responses yes;
    version "not disclosed";
};
''')
        admin.atomic(nginx, admin.render_nginx([]))
        admin.atomic(config / 'domains.json', '[]\n')
        admin.validate()
        run(['systemctl', 'enable', '--now', 'nginx', 'named'])
        admin.activate()
    except BaseException:
        shutil.copy2(backup / bind.name, bind)
        shutil.copy2(backup / options.name, options)
        nginx.unlink(missing_ok=True)
        if old_default and not default.exists():
            default.symlink_to(old_default)
        # Keep deployment metadata as evidence; no recursive cleanup.
        (config / 'BOOTSTRAP_FAILED').write_text(str(backup))
        for service in ('named', 'nginx'):
            subprocess.run(['systemctl', 'reload', service], capture_output=True)
        raise
    print('Fresh proxy initialized, no domains allowed yet. Backup:', backup)


if __name__ == '__main__':
    main()
