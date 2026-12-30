#!/usr/bin/env python3
"""Root once/minute collector. status.json schema v1:
 generated_at, collector_ok, boot_id, uptime, cpu_pct (interval average),
 memory_pct, memory_available_bytes, disk_pct, disk_free_bytes, services, optional tunnel_connections,
 connections, incoming_443 {connections,top_clients}, ssh_failed_5m, ssh_hour, upstream_errors_5m,
 traffic_5m {connections,bytes_in,bytes_out,top_sni,top_clients}, errors (bounded strings),
 events [{id,time,kind,message}]. Internal state.json retains cursors, CPU totals,
 journal cursor, fingerprints and 5-minute aggregate buckets (bounded IP counts).
"""
import collections
import datetime
import hashlib
import http.client
import ipaddress
import json
import os
import pathlib
import re
import shutil
import subprocess
import time

STATE = pathlib.Path('/var/lib/tastydns-monitor')
SSH_GUARD = pathlib.Path('/usr/local/sbin/tastydns-unban')
STREAM = pathlib.Path('/var/log/nginx/tastydns-stream.log')
WATCHED = ['/etc/nginx/nginx.conf', '/etc/nginx/modules-enabled', '/etc/bind/named.conf',
           '/etc/bind/named.conf.local', '/etc/bind/named.conf.options', '/etc/ssh/sshd_config',
           '/etc/ssh/sshd_config.d', '/etc/tastydns-bot/domains.json', '/etc/nginx/stream.d',
           '/etc/bind/tastydns', '/etc/ufw/user.rules', '/etc/ufw/user6.rules']


def atomic_json(path, value, mode=0o640):
    path = pathlib.Path(path)
    temp = path.with_suffix('.tmp')
    with temp.open('w', encoding='utf-8') as out:
        os.chmod(temp, mode)
        json.dump(value, out, ensure_ascii=False, separators=(',', ':'))
        out.flush()
        os.fsync(out.fileno())
    os.replace(temp, path)
    if os.name == 'posix':
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def load_json(path, default):
    try:
        if pathlib.Path(path).stat().st_size > 4_000_000:
            return default
        return json.loads(pathlib.Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return default


def read_incremental(path, cursor, cap=262144):
    """At most cap bytes; preserve incomplete lines; reset on rename/copytruncate."""
    try:
        with pathlib.Path(path).open('rb') as stream:
            stat = os.fstat(stream.fileno())
            identity = [stat.st_dev, stat.st_ino]
            pos = cursor.get('pos', 0) if cursor.get('identity') == identity else 0
            if pos > stat.st_size:
                pos = 0
            truncated = stat.st_size - pos > cap
            if truncated:
                pos = stat.st_size - cap
            stream.seek(pos)
            data = stream.read(cap)
            if truncated:
                cut = data.find(b'\n')
                if cut >= 0:
                    pos += cut + 1
                    data = data[cut + 1:]
            end = data.rfind(b'\n') + 1
            # An overlong line cannot pin the cursor forever.
            consumed = end if end else (len(data) if len(data) == cap else 0)
            lines = data[:end].decode('utf-8', errors='replace').splitlines()
            return lines, {'identity': identity, 'pos': pos + consumed}, truncated
    except FileNotFoundError:
        return [], {}, False


def parse_stream(line):
    try:
        row = json.loads(line)
        upstream = str(row.get('upstream', ''))
        if '127.0.0.1:1' in upstream.split(', ') or upstream == '-':
            return None
        status = int(row['status'])
        stamp = datetime.datetime.fromisoformat(row['time'].replace('Z', '+00:00')).timestamp()
        return {'time': stamp, 'sni': str(row.get('sni', '-'))[:253], 'client': str(row.get('client','-'))[:64],
                'bytes_in': max(0, int(row['bytes_in'])), 'bytes_out': max(0, int(row['bytes_out'])),
                'error': status >= 500, 'status': status}
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
        return None


def error_route(line):
    client = re.search(r', client: ([0-9a-fA-F:.]+),', line)
    upstream = re.search(r', upstream: "(?:\[([0-9a-fA-F:.]+)\]|([0-9.]+)):\d+"', line)

    def address(value):
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            return '?'

    source = address(client[1]) if client else '?'
    target = address(upstream[1] or upstream[2]) if upstream else '?'
    return f'{source} → {target}'


def command(argv, timeout=12):
    result = subprocess.run(argv, capture_output=True, timeout=timeout, check=False)
    if result.returncode:
        raise RuntimeError('collector command failed: ' + pathlib.Path(argv[0]).name)
    return result.stdout.decode('utf-8', errors='replace')[:524288]


def fingerprint():
    values = {}
    for root in WATCHED:
        path = pathlib.Path(root)
        files = sorted(path.rglob('*'))[:300] if path.is_dir() else [path]
        for file in files:
            try:
                if file.is_file() and file.stat().st_size <= 1048576:
                    values[str(file)] = hashlib.sha256(file.read_bytes()).hexdigest()
            except OSError:
                pass
    return values


def ssh_hour(end):
    start = end - 3600
    pattern = r'^(Invalid user |Failed (password|publickey) |Accepted (password|publickey) |.+authentication failure;)'
    output = subprocess.check_output(
        ['journalctl', '-q', '--no-pager', '-o', 'cat', '-u', 'ssh.service', '-u', 'sshd.service',
         '--since', f'@{start}', '--until', f'@{end - 1}.999999', '-n', '10000', '-g', pattern],
        timeout=10, text=True, errors='replace')
    clients = set()
    networks = collections.Counter()
    failed = success = 0
    rows = output.splitlines()
    for row in rows:
        if row.startswith('Accepted '):
            success += 1
            continue
        failed += 1
        match = re.search(r' from ([\da-fA-F:.]+) port \d+(?: ssh\d.*)?$', row) or re.search(r'\brhost=([\da-fA-F:.]+)\b', row)
        if match:
            try:
                addr = ipaddress.ip_address(match[1])
            except ValueError:
                continue
            clients.add(addr)
            network = ipaddress.ip_network((addr, 24 if addr.version == 4 else 64), strict=False)
            networks[str(network)] += 1

    first = datetime.datetime.fromtimestamp(start).strftime('%Y-%m-%d %H:%M:%S')
    local_end = datetime.datetime.fromtimestamp(end).astimezone()
    last = local_end.strftime('%Y-%m-%d %H:%M:%S')
    recent = set()
    partial = len(rows) == 10000
    has_log = False
    for path in (pathlib.Path('/var/log/fail2ban.log.1'), pathlib.Path('/var/log/fail2ban.log')):
        if not SSH_GUARD.exists() or not path.exists():
            continue
        has_log = True
        if path.stat().st_mtime < start:
            continue
        with path.open('rb') as log:
            offset = max(0, path.stat().st_size - 4194304)
            log.seek(offset)
            if offset:
                log.readline()
                partial |= log.peek(19)[:19] >= first.encode()
            for raw in log:
                if b'] Ban ' not in raw:
                    continue
                line = raw.decode(errors='replace')
                if first <= line[:19] < last:
                    match = re.search(r'\[sshd(?:-invalid-user)?\]\s+Ban ([\da-fA-F:.]+)\s*$', line)
                    if match:
                        recent.add(match[1])
    lines = [f'🛡 SSH • {first[8:10]}.{first[5:7]} {first[11:16]}–{last[11:16]} ({local_end:%Z})',
             f'Неудачных входов: {failed}', f'Уникальных IP: {len(clients)}',
             f'Успешных входов: {success}']
    if SSH_GUARD.exists():
        active = set()
        try:
            for jail in ('sshd', 'sshd-invalid-user'):
                active.update(command(['/usr/bin/fail2ban-client', 'get', jail, 'banip'], timeout=4).split())
            total = str(len(active))
        except (OSError, RuntimeError, subprocess.SubprocessError):
            total = 'нет данных'
        bans = len(recent) if has_log else 'нет данных'
        lines.extend([f'Заблокировано IP за час: {bans}', f'В бане на момент сводки: {total}'])
    if networks:
        lines.append('Основные подсети по числу отказов:')
        lines.extend(f'{net} — {n}' for net, n in networks.most_common(5))
    if partial:
        lines.append('Достигнут лимит чтения журнала. Сводка неполная.')
    return {'end': end, 'text': '\n'.join(lines), 'guard': SSH_GUARD.exists()}


def ready_connections(port):
    """Check the local connector, not just its systemd process. Never follow redirects."""
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=1)
    try:
        conn.request('GET', '/ready')
        response = conn.getresponse()
        if response.status == 503:
            return 0
        if response.status == 200:
            data = json.loads(response.read(1024))
            count = data.get('readyConnections') if isinstance(data, dict) else None
            if type(count) is int and count >= 0:
                return count
    except (OSError, http.client.HTTPException, ValueError):
        pass
    finally:
        conn.close()
    return None


def monitored_services(config):
    """Optional integrations are configured in server.json, independently of bot secrets."""
    units = {name: name for name in ('nginx', 'named', 'ssh')}
    if SSH_GUARD.exists():
        units['fail2ban'] = 'fail2ban'
    if config.get('dnsdist') is True:
        units['dnsdist'] = 'dnsdist'
    port = None
    if 'cloudflared' in config:
        tunnel = config['cloudflared']
        if not isinstance(tunnel, dict):
            raise ValueError('cloudflared')
        unit = tunnel.get('service', 'cloudflared')
        if not isinstance(unit, str) or not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_@.-]{0,199}', unit):
            raise ValueError('service')
        units['cloudflared'] = unit
        port = tunnel.get('metrics_port')
        if port is not None and (type(port) is not int or not 1 <= port <= 65535):
            raise ValueError('metrics_port')
    return units, port


def collect(now=None):
    now = now or time.time()
    STATE.mkdir(mode=0o750, parents=True, exist_ok=True)
    old = load_json(STATE / 'state.json', {})
    internal = dict(old)
    status = {'version': 1, 'generated_at': now, 'collector_ok': True, 'errors': [], 'events': []}
    pending = pathlib.Path('/var/lib/tastydns-admin/pending.json')
    # A normal in-progress transaction may take minutes; alert only after its deadline.
    status['transaction_pending'] = pending.exists() and now - pending.stat().st_mtime > 300
    events = [e for e in old.get('events', []) if e['time'] >= now - 86400][-100:]
    def event(kind, message, occurred=None, identity=None):
        stamp = now if occurred is None else occurred
        identity = identity or f'{stamp}:{kind}:{message}'
        event_id = hashlib.sha256(identity.encode()).hexdigest()[:20]
        if not any(e['id'] == event_id for e in events):
            events.append({'id': event_id, 'time': stamp, 'kind': kind, 'message': message[:400]})
    def failure(message):
        status['collector_ok'] = False
        status['errors'].append(message)
    try:
        status['boot_id'] = pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        status['uptime'] = float(pathlib.Path('/proc/uptime').read_text().split()[0])
        cpu = list(map(int, pathlib.Path('/proc/stat').read_text().splitlines()[0].split()[1:9]))
        total, idle = sum(cpu), cpu[3] + cpu[4]
        before = old.get('cpu', [total, idle])
        delta = total - before[0]
        status['cpu_pct'] = round(100 * (1 - (idle - before[1]) / delta), 1) if delta > 0 else 0
        internal['cpu'] = [total, idle]
        mem = {line.split(':')[0]: int(line.split()[1]) for line in pathlib.Path('/proc/meminfo').read_text().splitlines()}
        status['memory_pct'] = round(100 * (1 - mem['MemAvailable'] / mem['MemTotal']), 1)
        status['memory_available_bytes'] = mem['MemAvailable'] * 1024
        disk = shutil.disk_usage('/')
        status['disk_pct'] = round(disk.used / disk.total * 100, 1)
        status['disk_free_bytes'] = disk.free
    except (OSError, ValueError, KeyError):
        failure('Не удалось прочитать системные показатели')
    status['services'] = {}
    server = load_json('/etc/tastydns-bot/server.json', {})
    try:
        units, port = monitored_services(server.get('monitor', {}))
    except (AttributeError, ValueError):
        units, port = monitored_services({})
        failure('Проверьте раздел monitor в server.json')
    for service, unit in units.items():
        try:
            status['services'][service] = command(['systemctl', 'show', unit, '--property=ActiveState', '--value']).strip()
        except (OSError, subprocess.SubprocessError, RuntimeError):
            status['services'][service] = 'unknown'
            failure('Не удалось проверить службу ' + service)
    if port is not None:
        status['tunnel_connections'] = ready_connections(port)
    try:
        status['connections'] = max(0, len(command(['ss', '-Htn', 'state', 'established']).splitlines()))
    except (OSError, subprocess.SubprocessError, RuntimeError):
        status['connections'] = None
    try:
        live = command(['ss', '-Htn', 'state', 'established', '( sport = :443 )']).splitlines()
        clients = collections.Counter()
        for line in live:
            fields = line.split()
            if len(fields) >= 4:
                clients[fields[3].rsplit(':',1)[0].strip('[]')[:64]] += 1
        status['incoming_443'] = {'connections': len(live), 'top_clients': clients.most_common(10)}
    except (OSError, subprocess.SubprocessError, RuntimeError):
        status['incoming_443'] = {}
    local = time.localtime(now)
    end = int(now) - local.tm_min * 60 - local.tm_sec
    try:
        previous = old.get('ssh_hour', {})
        if previous.get('end') != end or previous.get('guard') != SSH_GUARD.exists():
            internal['ssh_hour'] = ssh_hour(end)
        status['ssh_hour'] = internal['ssh_hour']
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        failure('Не удалось собрать сводку SSH')
    buckets = [b for b in old.get('buckets', []) if now - 300 < b['time'] <= now + 30][-5:]
    bucket = {'time': now, 'ssh_failed': 0, 'upstream_errors': 0, 'connections': 0,
              'bytes_in': 0, 'bytes_out': 0, 'sni': {}, 'clients': {}}
    try:
        args = ['journalctl', '--no-pager', '-o', 'json', '-n', '1500', '-u', 'ssh.service', '-u', 'sshd.service']
        if old.get('journal_cursor'):
            args += ['--after-cursor', old['journal_cursor']]
        else:
            args += ['--since', '-5 minutes']
        try:
            journal = command(args)
        except RuntimeError:
            # Boot/vacuum may invalidate the old cursor; bounded time fallback.
            journal = command(args[:10] + ['--since', '-5 minutes'])
            event('gap', 'Курсор журнала сброшен; возможен неполный интервал SSH')
        rows = journal.splitlines()
        if len(rows) >= 1500:
            event('truncated', 'Достигнут лимит журнала SSH; счётчики могут быть неполными')
        for line in rows:
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if row.get('__CURSOR'):
                internal['journal_cursor'] = row['__CURSOR']
            message = str(row.get('MESSAGE', ''))
            if any(s in message for s in ('Failed password', 'Failed publickey', 'Invalid user', 'authentication failure')):
                bucket['ssh_failed'] += 1
            elif 'Accepted publickey' in message or 'Accepted password' in message:
                try:
                    occurred = int(row['__REALTIME_TIMESTAMP']) / 1_000_000
                except (KeyError, TypeError, ValueError):
                    occurred = now
                label = datetime.datetime.fromtimestamp(occurred).astimezone().strftime('%d.%m %H:%M:%S %Z')
                event('ssh_login', f'Успешный вход SSH ({label}): ' + message[:250],
                      occurred, row.get('__CURSOR'))
    except (OSError, subprocess.SubprocessError, RuntimeError):
        failure('Журнал SSH недоступен')
    try:
        lines, internal['stream_cursor'], truncated = read_incremental(STREAM, old.get('stream_cursor', {}))
        if truncated:
            event('truncated', 'Лимит чтения Nginx: часть трафика пропущена')
        for line in lines:
            parsed = parse_stream(line)
            if not parsed or parsed['time'] < now - 300 or parsed['time'] > now + 60:
                continue
            bucket['connections'] += 1
            bucket['bytes_in'] += parsed['bytes_in']
            bucket['bytes_out'] += parsed['bytes_out']
            if parsed['sni'] in bucket['sni'] or len(bucket['sni']) < 100:
                bucket['sni'][parsed['sni']] = bucket['sni'].get(parsed['sni'], 0) + 1
            if parsed['client'] in bucket['clients'] or len(bucket['clients']) < 100:
                bucket['clients'][parsed['client']] = bucket['clients'].get(parsed['client'], 0) + 1
    except OSError:
        failure('Журнал трафика недоступен')
    # TCP resets can be logged with stream status 200. Count error-log connections,
    # rather than interpreting stream statuses as HTTP errors.
    try:
        lines, internal['error_cursor'], truncated = read_incremental('/var/log/nginx/error.log', old.get('error_cursor', {}), 65536)
        errors = [line[:500] for line in lines if '127.0.0.1:1' not in line][-10:]
        status['errors'] += errors or old.get('errors', [])[-10:]
        failed_connections = set()
        routes = collections.Counter()
        for line in lines:
            if '127.0.0.1:1' in line or 'upstream' not in line:
                continue
            try:
                stamp = datetime.datetime.strptime(line[:19], '%Y/%m/%d %H:%M:%S').timestamp()
            except ValueError:
                continue
            if now - 300 <= stamp <= now + 30:
                match = re.search(r'\*(\d+) ', line)
                connection = match.group(1) if match else line
                if connection not in failed_connections:
                    failed_connections.add(connection)
                    routes[error_route(line)] += 1
        bucket['error_routes'] = dict(routes)
        bucket['upstream_errors'] = len(failed_connections)
        if truncated:
            event('truncated', 'Лимит чтения error.log; старые строки пропущены')
    except OSError:
        failure('Журнал ошибок Nginx недоступен')
    buckets.append(bucket)
    status['ssh_failed_5m'] = sum(b['ssh_failed'] for b in buckets)
    status['upstream_errors_5m'] = sum(b['upstream_errors'] for b in buckets)
    error_routes = collections.Counter()
    snis = collections.Counter()
    clients = collections.Counter()
    for b in buckets:
        error_routes.update(b.get('error_routes', {}))
        snis.update(b['sni'])
        clients.update(b.get('clients', {}))
    status['error_routes_5m'] = error_routes.most_common(7)
    status['traffic_5m'] = {k: sum(b[k] for b in buckets) for k in ('connections', 'bytes_in', 'bytes_out')}
    status['traffic_5m']['top_sni'] = snis.most_common(10)
    status['traffic_5m']['top_clients'] = clients.most_common(10)
    hashes = fingerprint()
    if old.get('hashes') and hashes != old['hashes']:
        changed = sorted(k for k in set(hashes) | set(old['hashes']) if hashes.get(k) != old['hashes'].get(k))
        event('config', 'Изменена конфигурация: ' + ', '.join(changed)[:300])
    status['events'] = events[-100:]
    internal.update(buckets=buckets, hashes=hashes, events=status['events'], errors=status['errors'][-10:])
    atomic_json(STATE / 'state.json', internal, 0o600)
    atomic_json(STATE / 'status.json', status)
    if os.name == 'posix':
        import grp
        os.chown(STATE / 'status.json', 0, grp.getgrnam('tastydns-bot').gr_gid)
    return status


if __name__ == '__main__':
    collect()

