"""Root-only, fixed-purpose transactional domain administrator. No shell evaluation."""
import base64
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

ETC = Path('/etc/tastydns-bot')
SERVER_CONFIG = ETC / 'server.json'
# Documentation-only fallback allows offline rendering/tests; main() requires real configuration.
SERVER = json.loads(SERVER_CONFIG.read_text()).get('proxy_ipv4') if SERVER_CONFIG.exists() else '203.0.113.10'
PROXY_IP = SERVER
REGISTRY = ETC / 'domains.json'
NGINX = Path('/etc/nginx/modules-enabled/99-tastydns-smartdns.conf')
BIND = Path('/etc/bind/named.conf.local')
ZONES = Path('/etc/bind/tastydns')
BACKUPS = Path('/var/lib/tastydns-admin')


def normalize(value):
    value = value.strip().lower().removesuffix('.')
    try:
        value = value.encode('idna').decode('ascii')
    except UnicodeError:
        raise ValueError('Неверное доменное имя') from None
    if len(value) > 253 or not re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?', value):
        raise ValueError('Нужно доменное имя без URL, пути, порта и wildcard')
    parts = value.split('.')
    if len(parts) < 2 or any(len(p) > 63 or not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]*[a-z0-9])?', p) for p in parts):
        raise ValueError('Неверные части доменного имени')
    if parts[-1].isdigit() or parts[-1] in {'local', 'localhost', 'internal', 'lan', 'home', 'arpa', 'invalid', 'test'}:
        raise ValueError('Локальный адрес или IP не разрешён')
    return value


def covered(domain, domains):
    return next((d for d in domains if domain == d or domain.endswith('.' + d)), None)


def check_add(domain, domains):
    if any(d.endswith('.' + domain) for d in domains):
        raise ValueError('Уже есть более узкая зона; автоматическое расширение запрещено')
    if len(domains) >= 100:
        raise ValueError('Достигнут предел 100 зон')


def render_nginx(domains):
    entries = '\n'.join(f'        .{d} $ssl_preread_server_name:443;' for d in sorted(domains))
    return '''# Managed by tastydns-admin. Use Telegram or tastydns-admin for domain edits.
stream {
    resolver 1.1.1.1 9.9.9.9 valid=60s ipv6=off;
    resolver_timeout 5s;
    log_format tastydns escape=json '{"time":"$time_iso8601","client":"$remote_addr",'
        '"sni":"$ssl_preread_server_name","status":$status,"bytes_in":$bytes_received,'
        '"bytes_out":$bytes_sent,"duration":$session_time,"upstream":"$upstream_addr"}';
    access_log /var/log/nginx/tastydns-stream.log tastydns buffer=16k flush=10s;
    map $ssl_preread_server_name $tastydns_upstream {
        hostnames;
        default 127.0.0.1:1;
''' + entries + '''
    }
    server {
        listen 127.0.0.1:443;
        listen __PROXY_IPV4__:443;
        ssl_preread on;
        proxy_connect_timeout 10s;
        proxy_timeout 300s;
        proxy_pass $tastydns_upstream;
    }
}
'''.replace('__PROXY_IPV4__', SERVER)


def render_bind(domains):
    return ''.join(f'zone "{d}" {{\n    type primary;\n    file "{ZONES}/db.{d}";\n    allow-transfer {{ none; }};\n}};\n\n' for d in sorted(domains))


def render_zone(domain):
    return (f'$TTL 300\n@ IN SOA ns1.{domain}. hostmaster.{domain}. (\n'
            f' {int(time.time())} 3600 600 604800 300 )\n'
            f'@ IN NS ns1.{domain}.\n@ IN A {SERVER}\nns1 IN A {SERVER}\n* IN A {SERVER}\n')


def atomic(path, content, mode=0o644):
    path = Path(path)
    if path.is_symlink():
        raise RuntimeError(f'Refusing symlink: {path}')
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix='.' + path.name)
    try:
        with os.fdopen(fd, 'wb') as file:
            file.write(content.encode() if isinstance(content, str) else content)
            file.flush()
            os.fsync(file.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
        if os.name == 'posix':
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def run(args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=25)
    if result.returncode:
        raise RuntimeError(f'{args[0]}: {(result.stderr or result.stdout)[-1500:]}')
    return result.stdout


def restore_snapshot(snapshot):
    for name, entry in snapshot.items():
        path = Path(name)
        if entry is None:
            path.unlink(missing_ok=True)
        else:
            atomic(path, base64.b64decode(entry['data']), entry['mode'])
            if hasattr(os, 'chown'):
                os.chown(path, entry['uid'], entry['gid'])


def transaction(changes, backups, validate, activate, restore):
    backups.mkdir(parents=True, exist_ok=True, mode=0o700)
    pending = backups / 'pending.json'
    if pending.exists():
        raise RuntimeError('Незавершённая операция: нужен tastydns-admin recover')
    snapshot = {}
    for path in changes:
        if path.is_symlink():
            raise RuntimeError('Symlinks are not allowed')
        stat = path.stat() if path.exists() else None
        snapshot[str(path)] = (dict(data=base64.b64encode(path.read_bytes()).decode(),
                                   mode=stat.st_mode & 0o777, uid=stat.st_uid, gid=stat.st_gid) if stat else None)
    backup = backups / f'backup-{time.time_ns()}.json'
    atomic(backup, json.dumps(snapshot), 0o600)
    atomic(pending, json.dumps(snapshot), 0o600)
    try:
        for path, data in changes.items():
            if data is None:
                path.unlink(missing_ok=True)
            else:
                atomic(path, data)
        validate()
        activate()
    except BaseException:
        restore_snapshot(snapshot)
        restore()
        pending.unlink()
        raise
    pending.unlink()
    for old in sorted(backups.glob('backup-*.json'))[:-20]:
        old.unlink()


def validate():
    run([shutil.which('named-checkconf') or '/usr/bin/named-checkconf', '-z'])
    run(['/usr/sbin/nginx', '-t'])


def activate():
    run(['/usr/bin/systemctl', 'reload', 'named'])
    run(['/usr/bin/systemctl', 'reload', 'nginx'])
    for name in ('named', 'nginx'):
        if run(['/usr/bin/systemctl', 'is-active', name]).strip() != 'active':
            raise RuntimeError(f'{name} is not active')


def public_destination(domain):
    answers = []
    for kind in ('A', 'AAAA'):
        text = run(['/usr/bin/dig', '@1.1.1.1', '+short', '+time=3', '+tries=1', domain, kind])
        for line in text.splitlines():
            try:
                addr = ipaddress.ip_address(line.strip())
            except ValueError:
                continue
            if not addr.is_global or str(addr) == SERVER:
                raise ValueError('Домен указывает на непубличный адрес или на сам VPS')
            answers.append(addr)
    if not any(a.version == 4 for a in answers):
        raise ValueError('Нет публичной A-записи: наш прокси использует IPv4')


def initialize():
    if REGISTRY.exists():
        return json.loads(REGISTRY.read_text())
    # Fail closed unless both existing configurations contain the same managed zones.
    text = BIND.read_text()
    domains = re.findall(r'zone\s+"([a-z0-9.-]+)"\s*\{', text)
    ng_domains = re.findall(r'^\s*\.([a-z0-9.-]+)\s+\$ssl_preread_server_name:443;', NGINX.read_text(), re.M)
    if not domains or set(domains) != set(ng_domains) or len(domains) != len(set(domains)):
        raise RuntimeError('Не удалось безопасно импортировать текущие зоны')
    for d in domains:
        normalize(d)
    changes = {REGISTRY: json.dumps(sorted(domains)), NGINX: render_nginx(domains), BIND: render_bind(domains)}
    transaction(changes, BACKUPS, validate, activate, lambda: (validate(), activate()))
    return sorted(domains)


def execute(action, value=None):
    if action in ('recover', 'recover-files'):
        pending = BACKUPS / 'pending.json'
        if pending.exists():
            restore_snapshot(json.loads(pending.read_text()))
            validate()
            if action == 'recover':
                activate()
            pending.unlink()
        return {'ok': True, 'message': 'Recovery complete'}
    if action == 'init':
        return {'ok': True, 'domains': initialize()}
    domains = json.loads(REGISTRY.read_text())
    if not isinstance(domains, list) or any(not isinstance(d, str) or normalize(d) != d for d in domains):
        raise RuntimeError('Invalid registry')
    if action == 'list':
        return {'ok': True, 'domains': domains}
    if action not in ('add', 'remove') or value is None:
        raise ValueError('Allowed actions: add DOMAIN, remove DOMAIN, list')
    domain = normalize(value)
    hosts = f'{SERVER} {domain}'
    if action == 'add' and covered(domain, domains):
        return {'ok': True, 'domains': domains, 'hosts': hosts,
                'message': f'Уже покрыт зоной {covered(domain, domains)}. Добавьте строку hosts на клиенте.'}
    if action == 'remove' and domain not in domains:
        raise ValueError('Зона не найдена; удаляются только точные записи из /domains')
    # Preserve manual changes: never silently replace a configuration changed outside this helper.
    if NGINX.read_text() != render_nginx(domains) or BIND.read_text() != render_bind(domains):
        raise RuntimeError('Конфигурация менялась вручную. Нужна проверка администратора через SSH')
    run(['/usr/local/sbin/tastydns-egress'])
    changes = {}
    if action == 'add':
        check_add(domain, domains)
        public_destination(domain)
        domains.append(domain)
        changes[ZONES / f'db.{domain}'] = render_zone(domain)
    else:
        domains.remove(domain)
        changes[ZONES / f'db.{domain}'] = None
    domains.sort()
    changes.update({REGISTRY: json.dumps(domains), NGINX: render_nginx(domains), BIND: render_bind(domains)})
    def check_live():
        activate()
        probe_domains = ([domain] if action == 'add' else []) + domains[:1]
        for d in set(probe_domains):
            if SERVER not in run(['/usr/bin/dig', '@127.0.0.1', '+short', '+time=1', '+tries=1', d, 'A']).splitlines():
                raise RuntimeError(f'Local DNS verification failed: {d}')
    transaction(changes, BACKUPS, validate, check_live, lambda: (validate(), activate()))
    return {'ok': True, 'domains': domains, 'hosts': hosts if action == 'add' else '',
            'message': ('Добавлена зона и её поддомены; конфигурации проверены и перечитаны. '
                        'Это не гарантирует доступность сайта или отсутствие проверки Cloudflare.' if action == 'add'
                        else 'Зона удалена. Удалите соответствующие записи hosts на клиентах.')}


def main():
    import fcntl
    if os.geteuid() != 0:
        raise SystemExit('root required')
    if not SERVER_CONFIG.exists() or not ipaddress.IPv4Address(SERVER).is_global:
        raise SystemExit('Set a public IPv4 in /etc/tastydns-bot/server.json first')
    sudo_user = os.environ.get('SUDO_USER', '')
    os.environ.clear()
    os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin', LANG='C.UTF-8')
    action = sys.argv[1] if len(sys.argv) > 1 else ''
    if len(sys.argv) > 3 or action not in ('add', 'remove', 'list', 'init', 'recover', 'recover-files'):
        raise SystemExit('Invalid action')
    if sudo_user and sudo_user != 'root' and action not in ('add', 'remove', 'list'):
        raise SystemExit('Administrative setup action requires direct root login')
    BACKUPS.mkdir(mode=0o700, exist_ok=True)
    with (BACKUPS / 'lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            result = execute(action, sys.argv[2] if len(sys.argv) == 3 else None)
        except Exception as exc:
            result = {'ok': False, 'message': str(exc)[:1800]}
        print(json.dumps(result, ensure_ascii=False))
        return 0 if result.get('ok') else 1


if __name__ == '__main__':
    sys.exit(main())
