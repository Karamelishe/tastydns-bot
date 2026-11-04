"""Interactive root-only credential setup; tokens never printed or passed in argv."""
import getpass
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import time
from urllib.parse import urlparse

from admin import atomic
from bot import telegram_call

CONFIG = Path('/etc/tastydns-bot/config.json')


def heartbeat_url(value):
    if not value:
        return ''
    parsed = urlparse(value)
    if (parsed.scheme != 'https' or parsed.netloc != 'hc-ping.com' or parsed.query or parsed.fragment
            or not re.fullmatch(r'/[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}', parsed.path)):
        raise ValueError('Нужен адрес https://hc-ping.com/UUID без дополнительных параметров')
    return value


def main():
    if os.geteuid() != 0 or not os.isatty(0):
        raise SystemExit('Запустите tastydns-bot-setup в интерактивной SSH-сессии root')
    old = json.loads(CONFIG.read_text()) if CONFIG.exists() else {}
    print('Настройка TastyDNS. Токен вводится скрыто; не отправляйте его в чат.')
    token = getpass.getpass('Токен от @BotFather (Enter — сохранить существующий): ').strip() or old.get('token', '')
    if not re.fullmatch(r'[0-9]+:[A-Za-z0-9_-]{20,}', token):
        raise SystemExit('Неверный формат токена')
    info = telegram_call(token, 'getMe', {}, timeout=15)
    print('Бот: @' + info['username'])
    raw = input('Ваш числовой Telegram ID (Enter — определить через привязку): ').strip()
    expected = int(raw) if raw else None
    if expected is not None and expected <= 0:
        raise SystemExit('ID должен быть положительным числом')
    value = getpass.getpass('Необязательно: секретный URL Healthchecks (Enter — сохранить/пропустить): ').strip()
    hb = heartbeat_url(value or old.get('heartbeat_url', ''))
    # Only now stop an existing bot, keeping old credentials intact until pairing succeeds.
    subprocess.run(['systemctl', 'stop', 'tastydns-bot'], check=True)
    try:
        webhook = telegram_call(token, 'getWebhookInfo', {}, timeout=15)
        if webhook.get('url'):
            raise RuntimeError('У бота уже настроен webhook. Используйте отдельного бота через @BotFather.')
        # Discard old messages before issuing a fresh out-of-band pairing code.
        updates = telegram_call(token, 'getUpdates', {'offset': -1, 'timeout': 0}, timeout=15)
        offset = max((u['update_id'] + 1 for u in updates), default=0)
        code = secrets.token_hex(8)
        issued = time.time()
        print(f'Откройте личный чат с @{info["username"]}, нажмите Start и отправьте:')
        print('/pair ' + code)
        print('Ожидаю 5 минут. Эта команда привяжет только ваш личный чат.')
        owner = None
        while time.time() - issued < 300:
            updates = telegram_call(token, 'getUpdates', {'offset': offset, 'timeout': 20,
                                                        'allowed_updates': json.dumps(['message'])}, timeout=30)
            for update in updates:
                offset = max(offset, update['update_id'] + 1)
                msg = update.get('message', {})
                sender = msg.get('from', {})
                chat = msg.get('chat', {})
                if (msg.get('text', '').strip() == '/pair ' + code and msg.get('date', 0) >= issued - 2
                        and chat.get('type') == 'private' and sender.get('id') == chat.get('id')
                        and not sender.get('is_bot') and (expected is None or sender['id'] == expected)):
                    owner = sender['id']
            if owner:
                break
        if not owner:
            raise RuntimeError('Время привязки истекло; прежние настройки сохранены')
        atomic(CONFIG, json.dumps({'token': token, 'owner_id': owner, 'heartbeat_url': hb}, indent=2), 0o640)
        import grp
        os.chown(CONFIG, 0, grp.getgrnam('tastydns-bot').gr_gid)
        import pwd
        bot_user = pwd.getpwnam('tastydns-bot')
        # A new bot has a different update sequence; never carry old offsets or pending actions.
        state_path = Path('/var/lib/tastydns-bot/state.json')
        atomic(state_path, json.dumps({'offset': offset}), 0o600)
        os.chown(state_path, bot_user.pw_uid, bot_user.pw_gid)
        telegram_call(token, 'getUpdates', {'offset': offset, 'timeout': 0}, timeout=15)
        print(f'Сохранено: {CONFIG}. Владелец: {owner}.')
        telegram_call(token, 'sendMessage', {'chat_id': owner, 'text': 'TastyDNS: привязка подтверждена. Отправьте /status или /help.'}, timeout=15)
        subprocess.run(['systemctl', 'enable', '--now', 'tastydns-bot'], check=True)
        print('Бот запущен. В Telegram: /status, /test, /help.')
        if not hb:
            print('Внешнее оповещение о полном отключении ещё НЕ настроено. См. /opt/tastydns-bot/README.md.')
    except BaseException:
        # Bring back the waiting or previously configured service even if setup is cancelled.
        subprocess.run(['systemctl', 'start', 'tastydns-bot'], check=False)
        raise


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print('\nНастройка отменена.')
    except Exception as exc:
        # Network exceptions from telegram_call are sanitized; never print token-bearing URL.
        print('Настройка не завершена: ' + str(exc)[:300])
        raise SystemExit(1)
