#!/usr/bin/env python3
"""Private Telegram operator. Durable offsets and one-use confirmations precede mutation.
Alert state: active condition map, last sample/boot, CPU streak, seen event IDs;
queue bounded to 40 messages, SSH logins prioritized, persisted on retry.
"""
import ipaddress
import json
import logging
import pathlib
import re
import secrets
import subprocess
import time
import urllib.parse
import urllib.request

from collector import SSH_GUARD, atomic_json, load_json

CONFIG = pathlib.Path('/etc/tastydns-bot/config.json')
STATUS = pathlib.Path('/var/lib/tastydns-monitor/status.json')
ADDERS = pathlib.Path('/etc/tastydns-bot/domain-adders.json')
ADD_HELP = 'Чтобы добавить домен, отправьте /add example.org и подтвердите своей командой /confirm КОД. Для отмены — /cancel.'
HELP = ('Команды: /status /errors /security /traffic /domains\n'
        '/add DOMAIN /remove DOMAIN /confirm CODE /cancel /hosts DOMAIN /test\n'
        'Добавление разрешает весь поддоменный subtree. hosts требует конкретных имён.\n'
        'Монитор видит TCP/TLS SNI и байты, но не содержимое TLS или HTTP/Cloudflare 403.\n'
        'При отключении VPS уведомить может только внешний Healthchecks.')


def telegram_call(token, method, params, timeout=40):
    """Return Telegram result; never expose credential-bearing URLs in exceptions."""
    try:
        request = urllib.request.Request('https://api.telegram.org/bot' + token + '/' + method,
                                         data=urllib.parse.urlencode(params).encode())
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(2_000_001)
        if len(raw) > 2_000_000:
            raise ValueError('oversize')
        data = json.loads(raw)
        if data.get('ok') is not True:
            raise ValueError('api error')
        return data['result']
    except Exception:
        raise RuntimeError('Telegram API недоступен или отклонил запрос') from None


def valid_heartbeat(url):
    return isinstance(url, str) and re.fullmatch(r'https://hc-ping\.com/[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}', url) is not None


def heartbeat_ready(status, now, polling_ok):
    return polling_ok and status.get('collector_ok') is True and 0 <= now - status.get('generated_at', 0) <= 180


def normalize(domain):
    # Import the root helper's single domain policy when deployed.
    from admin import normalize as normalize_domain
    return normalize_domain(domain)


def admin_call(action, domain):
    try:
        argv = ['/usr/bin/sudo', '-n', '/usr/local/sbin/tastydns-admin', action]
        if domain:
            argv.append(domain)
        result = subprocess.run(argv, capture_output=True, timeout=240, check=False, text=True)
        value = json.loads(result.stdout[:65536])
        if not isinstance(value, dict):
            raise ValueError('invalid helper response')
        return value
    except (OSError, ValueError, subprocess.SubprocessError):
        return {'ok': False, 'message': 'Помощник недоступен или операция прервана. Проверьте /domains и /status.'}


def unban_ssh(address):
    try:
        result = subprocess.run(['/usr/bin/sudo', '-n', str(SSH_GUARD)],
                                input=address + '\n', timeout=20, text=True, capture_output=True)
    except (OSError, subprocess.SubprocessError):
        return 'Не удалось проверить результат разблокировки. Повторите /unban позже.'
    if result.returncode:
        return 'Не удалось подтвердить снятие всех SSH-банов. Проверьте Fail2ban.'
    if not result.stdout.strip():
        return f'У {address} нет активного SSH-бана.'
    return f'С {address} снят SSH-бан ({result.stdout.strip()}).'


def upstream_summary(status):
    total = status.get('upstream_errors_5m', 0)
    lines = [f'Ошибки upstream / 5 мин: {total}']
    routes = status.get('error_routes_5m', [])
    if routes:
        lines.append('IP клиента → IP сервера — ошибок')
        lines.extend(f'{pair} — {count}' for pair, count in routes)
    remaining = total - sum(count for _, count in routes)
    if remaining > 0:
        lines.append(f'Ещё ошибок без разбивки: {remaining}')
    return '\n'.join(lines)


def evaluate_alerts(status, state, now):
    alerts = []
    fresh = 0 <= now - status.get('generated_at', 0) <= 180
    conditions = {'collector': (not fresh, 'Монитор устарел: нет свежих данных'),
                  'collector_error': (fresh and not status.get('collector_ok', False), 'Ошибка сбора мониторинга')}
    sample = status.get('generated_at', 0)
    if fresh:
        conditions['transaction'] = (status.get('transaction_pending',False), 'Операция настройки доменов не завершена: требуется проверка root')
        for name, value in status.get('services', {}).items():
            conditions['service_' + name] = (value != 'active', 'Служба ' + name + ': ' + value)
        for field, threshold, label in [('disk_pct',85,'Диск'),('memory_pct',90,'Память')]:
            conditions[field] = (status.get(field,0) >= threshold, label + ': ' + str(status.get(field,0)))
        conditions['upstream_errors_5m'] = (status.get('upstream_errors_5m', 0) >= 10, upstream_summary(status))
        if sample != state.get('sample'):
            streak = state.get('cpu_streak', 0) if sample - state.get('sample', sample) <= 120 else 0
            state['cpu_streak'] = streak + 1 if status.get('cpu_pct',0) >= 90 else 0
        conditions['cpu'] = (state.get('cpu_streak',0) >= 3, 'CPU ≥90% три измерения подряд')
        boot = status.get('boot_id')
        if state.get('boot') and boot != state['boot']:
            alerts.append('VPS перезапущен: изменился boot ID')
        if state.get('sample') and sample - state['sample'] > 180:
            alerts.append('Мониторинг возобновлён после пробела наблюдения; точная длительность сбоя неизвестна')
        state.update(boot=boot, sample=sample)
        recent = state.get('seen', [])
        seen = set(recent)
        for event in status.get('events', [])[-100:]:
            if event['id'] not in seen and now - event['time'] <= 86400:
                alerts.append(event['message'])
            if event['id'] not in seen:
                recent.append(event['id'])
            seen.add(event['id'])
        state['seen'] = recent[-200:]
    active = state.setdefault('active', {})
    active.pop('ssh_failed_5m', None)
    for key, (bad, message) in conditions.items():
        if bad and not active.get(key):
            alerts.append('⚠ ' + message)
        elif not bad and active.get(key):
            alerts.append('Восстановлено: ' + key)
        active[key] = bool(bad)
    return alerts


class Bot:
    def __init__(self, config, directory=pathlib.Path('/var/lib/tastydns-bot'), admin=admin_call):
        self.config = config
        self.directory = pathlib.Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.state_path = self.directory / 'state.json'
        self.state = load_json(self.state_path, {})
        self.admin = admin

    def save(self):
        atomic_json(self.state_path, self.state, 0o600)

    def process(self, update, now=None):
        now = time.time() if now is None else now
        update_id = update.get('update_id')
        if type(update_id) is not int or update_id < self.state.get('offset', 0):
            return []
        self.state['offset'] = update_id + 1
        self.save()  # Durable before command effects; favor at-most-once over replay.
        result = self.handle(update, now)
        self.save()
        return result

    def handle(self, update, now):
        message = update.get('message', {})
        owner = self.config['owner_id']
        chat = message.get('chat', {})
        sender = message.get('from', {}).get('id')
        if (chat.get('type') != 'private' or type(sender) is not int or type(chat.get('id')) is not int
                or sender != chat['id']):
            return []
        is_owner = sender == owner
        if not is_owner and sender not in self.config.get('adders', ()):
            return []
        words = str(message.get('text', '')).strip().split()
        if not words:
            return []
        command = words[0].split('@')[0].lower()
        argument = words[1] if len(words) == 2 else ''
        if not is_owner and command not in ('/start', '/help', '/add', '/confirm', '/cancel'):
            return ['Эта команда доступна только владельцу.']
        pending_key = 'pending' if is_owner else f'pending_add_{sender}'
        if command in ('/add', '/remove', '/unban', '/confirm', '/cancel'):
            date = message.get('date', 0)
            if not isinstance(date, (int,float)) or not -30 <= now - date <= 120:
                return ['Сообщение устарело; отправьте команду заново.']
        if command in ('/start','/help'):
            if not is_owner:
                return [ADD_HELP]
            return [HELP + ('\n/unban IP — снять SSH-бан с одного адреса, затем /confirm КОД' if SSH_GUARD.exists() else '')]
        if command == '/cancel':
            self.state.pop(pending_key, None)
            return ['Операция отменена.']
        if command == '/unban' and is_owner:
            if not SSH_GUARD.exists():
                return ['Для /unban подключите Fail2ban по инструкции в README.']
            try:
                address = ipaddress.ip_address(argument)
                if '%' in argument or address.is_multicast or address.is_unspecified or address.is_loopback:
                    raise ValueError
            except ValueError:
                return ['Укажите один внешний IP без порта или маски. Пример: /unban 192.0.2.123']
            code = secrets.token_hex(4)
            self.state[pending_key] = {'action': 'unban', 'ip': str(address), 'code': code, 'expires': now + 120}
            return [f'Снять блокировку SSH для {address} в обоих правилах Fail2ban?\nПодтвердите за 120 секунд: /confirm {code}']
        if command in ('/add','/remove'):
            try:
                domain = normalize(argument)
            except (ValueError, UnicodeError):
                return ['Некорректный домен. Пример: /add example.org']
            code = secrets.token_hex(4)
            self.state[pending_key] = {'action': command[1:], 'domain': domain, 'code': code, 'expires': now + 120}
            return [f'{command[1:]} {domain}: разрешение охватывает домен и все поддомены.\nПодтвердите за 120 секунд: /confirm {code}']
        if command == '/confirm':
            pending = self.state.get(pending_key)
            if not pending or pending['expires'] < now or (not is_owner and pending['action'] != 'add'):
                self.state.pop(pending_key, None)
                return ['Срок подтверждения истёк или операция отсутствует.']
            if not argument.isascii() or not secrets.compare_digest(argument, pending['code']):
                return ['Неверный код подтверждения.']
            self.state.pop(pending_key, None)
            self.save()  # Consume once before privileged call, including crashes/failures.
            if pending['action'] == 'unban' and is_owner:
                return [unban_ssh(pending['ip'])]
            result = self.admin(pending['action'],pending['domain'])
            if not is_owner:
                if result.get('ok'):
                    return ['Готово. Домен доступен: ' + pending['domain']]
                return ['Добавить домен не удалось. Обратитесь к владельцу бота.']
            response = ('Готово: ' if result.get('ok') else 'Ошибка: ') + str(result.get('message','Нет ответа'))[:2500]
            if result.get('ok') and result.get('hosts'):
                response += '\nНа клиенте вручную обновите hosts (wildcard не поддерживается):\n' + str(result['hosts'])[:900]
            return [response]
        if command == '/domains':
            result = self.admin('list','')
            return ['\n'.join(result.get('domains', [])) or result.get('message','Список пуст.')]
        if command == '/hosts':
            try:
                domain = normalize(argument)
            except (ValueError, UnicodeError):
                return ['Некорректный домен. Пример: /hosts example.org']
            from admin import PROXY_IP
            return [f'{PROXY_IP} {domain}\nВ hosts нет wildcard: добавляйте каждое конкретное имя отдельно.']
        status = load_json(STATUS,{})
        fresh = 0 <= now - status.get('generated_at',0) <= 180
        warning = '' if fresh else '⚠ Данные монитора устарели.\n'
        if command in ('/status','/test'):
            services = ', '.join(f'{k}: {v}' for k,v in status.get('services',{}).items())
            available = round(status.get('memory_available_bytes',0)/1048576)
            free = round(status.get('disk_free_bytes',0)/1073741824,1)
            return [warning + f'Telegram: доступен\n{services}\nCPU: {status.get("cpu_pct","?")}% Память: {status.get("memory_pct","?")}% Диск: {status.get("disk_pct","?")}%\nДоступная память: {available} MiB; свободный диск: {free} GiB\nUptime: {int(status.get("uptime",0))} сек. TCP соединений: {status.get("connections","?")}\nСбор: {"OK" if status.get("collector_ok") else "ошибка/нет данных"}\nВнешний heartbeat: {"настроен" if self.config.get("heartbeat_url") else "не настроен"}']
        if command == '/errors':
            recent = '\n'.join(status.get('errors', [])[-6:]) or 'Последние ошибки не зарегистрированы.'
            return [warning + upstream_summary(status) + '\n\nПоследние записи журнала:\n' + recent]
        if command == '/security':
            events = [e['message'] for e in status.get('events',[]) if e['kind'] in ('ssh_login','config')][-5:]
            report = status.get('ssh_hour', {}).get('text') or 'За прошлый час сводки нет.'
            return [warning + f'Неудачных входов SSH / 5 мин: {status.get("ssh_failed_5m",0)}\n' + report + '\n\n' + '\n'.join(events)]
        if command == '/traffic':
            traffic = status.get('traffic_5m',{})
            top = '\n'.join(f'{host}: {count}' for host,count in traffic.get('top_sni',[]))
            clients = ', '.join(f'{ip}: {count}' for ip,count in traffic.get('top_clients',[])) or 'нет'
            live = ', '.join(f'{ip}: {count}' for ip,count in status.get('incoming_443',{}).get('top_clients',[])) or 'нет'
            return [warning + f'За последние ~5 мин (завершённые соединения): {traffic.get("connections",0)}\nОт клиента: {traffic.get("bytes_in",0)} байт; клиенту: {traffic.get("bytes_out",0)} байт\nОшибки upstream: {status.get("upstream_errors_5m",0)}\n{top}\nIP за 5 мин: {clients}\nСейчас входящие 443: {live}\nСтатусы TCP stream не являются HTTP-статусами; содержимое TLS скрыто.']
        return ['Неизвестная команда. /help']

    def send(self, text, chat_id=None):
        recipient = self.config['owner_id'] if chat_id is None else chat_id
        telegram_call(self.config['token'], 'sendMessage', {'chat_id': recipient, 'text': text[:3900]}, timeout=15)

    def monitor(self, now):
        status = load_json(STATUS,{})
        alerts = evaluate_alerts(status, self.state.setdefault('alerts',{}), now)
        queue = self.state.setdefault('queue',[])
        obsolete = ('🛡 SSH • ', '⚠ Неудачные входы SSH / 5 мин:', 'Восстановлено: ssh_failed_5m')
        queue[:] = [msg for msg in queue if not msg.startswith(obsolete)]
        for alert in alerts:
            if alert not in queue:
                queue.append(alert[:1500])
        self.state['queue'] = queue[-40:]
        self.state['queue'].sort(key=lambda msg: not msg.startswith('Успешный вход SSH'))
        self.save()
        return status

    def flush_alerts(self, now):
        queue = self.state.setdefault('queue',[])
        if not queue:
            return
        interval = 3 if queue[0].startswith('Успешный вход SSH') else 60
        if now - self.state.get('last_send',0) < interval:
            return
        self.state['last_send'] = now
        try:
            self.send(queue[0])
        except RuntimeError:
            logging.warning('Не удалось отправить уведомление; повтор позже')
        else:
            queue.pop(0)
        self.save()

    def run(self):
        while True:
            polling_ok = False
            try:
                updates = telegram_call(self.config['token'],'getUpdates',
                    {'offset': self.state.get('offset',0),'timeout':25,'limit':50,'allowed_updates':json.dumps(['message'])}, timeout=35)
                polling_ok = True
                for update in updates:
                    for response in self.process(update):
                        try:
                            self.send(response, update['message']['chat']['id'])
                        except RuntimeError:
                            logging.warning('Не удалось отправить ответ; команда не повторяется')
            except RuntimeError:
                logging.warning('Telegram polling временно недоступен')
                time.sleep(10)
            now = time.time()
            status = self.monitor(now)
            self.flush_alerts(now)
            url = self.config.get('heartbeat_url')
            if valid_heartbeat(url) and heartbeat_ready(status,now,polling_ok) and now-self.state.get('last_heartbeat',0)>=60:
                try:
                    with urllib.request.urlopen(url,timeout=10) as response:
                        response.read(1024)
                    self.state['last_heartbeat'] = now
                    self.save()
                except Exception:
                    logging.warning('Heartbeat временно недоступен')


def main():
    logging.basicConfig(level=logging.INFO,format='%(asctime)s %(levelname)s %(message)s')
    announced = False
    while True:
        config = load_json(CONFIG,{})
        if (isinstance(config,dict) and isinstance(config.get('token'),str) and config['token']
                and type(config.get('owner_id')) is int and config['owner_id'] > 0
                and (not config.get('heartbeat_url') or valid_heartbeat(config['heartbeat_url']))):
            break
        if not announced:
            logging.info('Ожидание настройки: запустите tastydns-bot-setup от root')
            announced = True
        time.sleep(30)
    adders = load_json(ADDERS, [])
    config['adders'] = {uid for uid in adders if type(uid) is int and uid > 0} if isinstance(adders, list) else set()
    Bot(config).run()


if __name__ == '__main__':
    main()

