import importlib
import io
import json
import pathlib
import sys
import tempfile
import unittest
import urllib.error
import xml.etree.ElementTree as ET
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

class AvailabilityTests(unittest.TestCase):
    def test_runtime_modules_exist(self):
        self.assertIsNotNone(importlib.util.find_spec('bot'), 'bot runtime must be implemented')
        self.assertIsNotNone(importlib.util.find_spec('collector'), 'collector must be implemented')

@unittest.skipUnless(importlib.util.find_spec('bot') and importlib.util.find_spec('collector'), 'runtime not implemented')
class RuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bot = importlib.import_module('bot')
        cls.collector = importlib.import_module('collector')

    def message(self, text, date=1000, uid=42, chat=42, kind='private', update=1):
        return {'update_id': update, 'message': {'date': date, 'from': {'id': uid}, 'chat': {'id': chat, 'type': kind}, 'text': text}}

    def engine(self, tmp, admin=None):
        return self.bot.Bot({'token': '123:SECRET', 'owner_id': 42}, pathlib.Path(tmp), admin=admin or (lambda a,d: {'ok': True, 'message': 'done'}))

    def test_status_and_test_render_html_only_for_owner_cards(self):
        snapshot = dict(generated_at=990, collector_ok=True, uptime=90060, cpu_pct=5,
                        memory_pct=30, disk_pct=40, memory_available_bytes=700*2**20,
                        disk_free_bytes=5*2**30, connections=15, incoming_443={'connections': 6},
                        upstream_errors_5m=0, services=dict.fromkeys(('nginx','named','ssh'), 'active'))
        with tempfile.TemporaryDirectory() as tmp, patch.object(self.bot, 'telegram_call') as send:
            engine = self.engine(tmp)
            with patch.object(self.bot, 'load_json', return_value=snapshot):
                card = engine.handle(self.message('/status'), 1000)[0]
                self.assertEqual(card, engine.handle(self.message('/test'), 1000)[0])
            ET.fromstring('<root>' + card + '</root>')
            self.assertIn('Всё в норме', card)
            self.assertIn('1 д 1 ч 1 мин', card)
            for name in ('cloudflared', 'dnsdist', 'Fail2ban'):
                self.assertNotIn(name, card)
            engine.send(card)
            self.assertEqual(send.call_args.args[2]['parse_mode'], 'HTML')
            engine.send('log <untrusted>')
            self.assertNotIn('parse_mode', send.call_args.args[2])
            snapshot['services'].update(cloudflared='active', dnsdist='active', fail2ban='active')
            def render(**changes):
                return self.bot.status_card(dict(snapshot, **changes), 1000, True, 980)
            self.assertIn('активных каналов 4', render(tunnel_connections=4))
            self.assertIn('нет связи', render(tunnel_connections=0))
            self.assertIn('нет данных', render(tunnel_connections=None))
            self.assertIn('устарели', render(generated_at=700))
            self.assertIn('Требует внимания', render(disk_pct=86))
            self.assertIn('Нет данных', self.bot.status_card({}, 1000, False, None))

    def test_optional_monitoring_and_local_readiness(self):
        with patch.object(self.collector, 'SSH_GUARD') as guard:
            guard.exists.return_value = False
            units, port = self.collector.monitored_services({})
            self.assertEqual(set(units), {'nginx', 'named', 'ssh'})
            self.assertIsNone(port)
            guard.exists.return_value = True
            units, port = self.collector.monitored_services({
                'dnsdist': True, 'cloudflared': {'service': 'ssh-tunnel', 'metrics_port': 20241}})
            self.assertEqual(units['cloudflared'], 'ssh-tunnel')
            self.assertIn('fail2ban', units)
            self.assertIn('dnsdist', units)
            self.assertEqual(port, 20241)
            for invalid in ({'service':'--help'}, {'metrics_port':False}, {'metrics_port':65536}):
                with self.assertRaises(ValueError):
                    self.collector.monitored_services({'cloudflared': invalid})
        with patch.object(self.collector.http.client, 'HTTPConnection') as conn:
            response = conn.return_value.getresponse.return_value
            response.status = 200
            response.read.return_value = b'{"readyConnections":4}'
            self.assertEqual(self.collector.ready_connections(port), 4)
            conn.assert_called_once_with('127.0.0.1', port, timeout=1)
            conn.return_value.request.assert_called_once_with('GET', '/ready')
            response.status = 503
            self.assertEqual(self.collector.ready_connections(port), 0)
            response.status = 302
            self.assertIsNone(self.collector.ready_connections(port))
            conn.return_value.request.side_effect = TimeoutError()
            self.assertIsNone(self.collector.ready_connections(port))

    def test_retry_telegram_reply_only_on_transient_errors(self):
        def http_error(code, seconds=3):
            payload = json.dumps({'parameters': {'retry_after': seconds}}).encode()
            return urllib.error.HTTPError('https://api.telegram.org/bot123:SECRET', code,
                                          'SECRET', {}, io.BytesIO(payload))
        for error, delay in [(TimeoutError('SECRET'), 2), (http_error(503), 2),
                             (http_error(429), 3), (http_error(429, 60), None),
                             (http_error(403), None)]:
            with self.subTest(delay=delay), tempfile.TemporaryDirectory() as tmp, \
                    patch.object(self.bot.urllib.request, 'urlopen', side_effect=error) as call, \
                    patch.object(self.bot.time, 'sleep') as sleep, self.assertLogs(level='WARNING') as logs:
                self.engine(tmp).reply('PRIVATE', 42)
                self.assertEqual(call.call_count, 2 if delay else 1)
                if delay:
                    sleep.assert_called_once_with(delay)
                    self.assertEqual(call.call_args_list[0].args[0].data, call.call_args_list[1].args[0].data)
                else:
                    sleep.assert_not_called()
                self.assertNotIn('SECRET', str(logs.output))
                self.assertNotIn('PRIVATE', str(logs.output))

    def test_authorization_and_stale_mutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            calls=[]
            bot=self.engine(tmp, lambda a,d: calls.append((a,d)))
            for msg in [self.message('/add example.org', uid=43), self.message('/add example.org', chat=43), self.message('/add example.org',kind='group')]:
                self.assertEqual(bot.handle(msg,1000), [])
            self.assertIn('устар', bot.handle(self.message('/add example.org',date=800),1000)[0])
            self.assertFalse(calls)
            self.assertIsNone(bot.state.get('pending'))

    def test_confirmation_one_use_expiry_and_offset_saved_before_action(self):
        with tempfile.TemporaryDirectory() as tmp:
            calls=[]
            def admin(action,domain):
                saved=json.loads((pathlib.Path(tmp)/'state.json').read_text())
                self.assertEqual(saved['offset'],3)
                self.assertIsNone(saved.get('pending'))
                calls.append((action,domain))
                return {'ok':True,'message':'done'}
            bot=self.engine(tmp,admin)
            bot.process(self.message('/add example.org',update=1),1000)
            code=bot.state['pending']['code']
            bot.process(self.message('/confirm '+code,update=2),1001)
            bot.process(self.message('/confirm '+code,update=3),1002)
            self.assertEqual(calls,[('add','example.org')])
            bot.process(self.message('/remove example.org',update=4),1003)
            code=bot.state['pending']['code']
            self.assertIn('ист',bot.process(self.message('/confirm '+code,date=1124,update=5),1124)[0])
            self.assertEqual(len(calls),1)
            self.assertEqual(bot.process(self.message('/add example.net',update=4),1124),[])

    def test_success_includes_hosts_and_list_has_no_empty_sudo_argument(self):
        with tempfile.TemporaryDirectory() as tmp:
            bot=self.engine(tmp,lambda a,d:{'ok':True,'message':'done','hosts':'203.0.113.10 example.org'})
            bot.process(self.message('/add example.org'),1000)
            result=bot.process(self.message('/confirm '+bot.state['pending']['code'],update=2),1001)
            self.assertIn('203.0.113.10 example.org',result[0])
        fake=type('Result',(),{'stdout':'{"ok":true,"domains":[]}'})()
        with patch.object(self.bot.subprocess,'run',return_value=fake) as run:
            self.bot.admin_call('list','')
            self.assertEqual(run.call_args.args[0],['/usr/bin/sudo','-n','/usr/local/sbin/tastydns-admin','list'])

    def test_add_only_user_has_separate_confirmation_and_no_monitor_access(self):
        with tempfile.TemporaryDirectory() as tmp:
            calls = []
            def admin(action, domain):
                calls.append((action, domain))
                return {'ok': True}

            bot = self.engine(tmp, admin)
            bot.config['adders'] = {43}
            def guest(command):
                return bot.handle(self.message(command, uid=43, chat=43), 1000)

            bot.handle(self.message('/remove example.org'), 1000)
            owner_code = bot.state['pending']['code']
            self.assertNotIn('/security', guest('/help')[0])
            for command in ['/security', '/traffic', '/errors', '/status', '/domains', '/remove example.org']:
                self.assertIn('владельцу', guest(command)[0])
            guest('/confirm ' + owner_code)
            guest('/cancel')
            self.assertEqual(bot.state['pending']['code'], owner_code)
            self.assertEqual(calls, [])
            reply = guest('/add example.net')[0]
            code = reply.split('/confirm ')[1]
            guest('/confirm ' + code)
            guest('/confirm ' + code)
            bot.handle(self.message('/confirm ' + owner_code), 1000)
            self.assertEqual(calls, [('add', 'example.net'), ('remove', 'example.org')])

    def test_upstream_addresses_in_owner_alert_and_errors(self):
        route = self.collector.error_route('recv() failed, client: 192.0.2.1, server: 192.0.2.2:443, upstream: "[2001:db8::1]:443"')
        self.assertEqual(route, '192.0.2.1 → 2001:db8::1')
        status = {'generated_at': 1000, 'collector_ok': True, 'upstream_errors_5m': 12,
                  'error_routes_5m': [[route, 10]]}
        alert = self.bot.evaluate_alerts(status, {}, 1000)[0]
        with tempfile.TemporaryDirectory() as tmp:
            bot = self.engine(tmp)
            with patch.object(self.bot, 'load_json', return_value=status):
                reply = bot.handle(self.message('/errors'), 1000)[0]
        for text in [alert, reply]:
            self.assertIn(route + ' — 10', text)
            self.assertIn('без разбивки: 2', text)

    def test_unban_requires_private_owner_confirmation_for_one_ip(self):
        helper = ROOT / 'fail2ban' / 'tastydns-unban'
        with tempfile.TemporaryDirectory() as tmp, patch.object(self.bot.subprocess, 'run') as invoke, \
                patch.object(self.bot, 'SSH_GUARD', helper):
            bot = self.engine(tmp)
            bot.config['adders'] = {43}
            command = '/unban 192.0.2.123'
            def ask(text, uid=42, now=1000):
                return bot.handle(self.message(text, uid=uid, chat=uid, date=now), now)[0]
            self.assertIn('владельцу', ask(command, 43))
            self.assertEqual(bot.handle(self.message(command, kind='group'), 1000), [])
            for value in ('all', '192.0.2.0/24', '--all', '192.0.2.123 extra', 'fe80::a%1', 'example.org'):
                ask('/unban ' + value)
                self.assertFalse(bot.state.get('pending'))
            confirm = '/confirm ' + ask(command).split('/confirm ')[1]
            ask(confirm, 43)
            ask(confirm, now=1121)
            invoke.assert_not_called()
            invoke.return_value.returncode = 0
            invoke.return_value.stdout = 'sshd\n'
            confirm = '/confirm ' + ask(command).split('/confirm ')[1]
            ask(confirm)
            ask(confirm)
            invoke.assert_called_once()
            self.assertEqual(invoke.call_args.args[0], ['/usr/bin/sudo', '-n', str(helper)])
            self.assertEqual(invoke.call_args.kwargs['input'], '192.0.2.123\n')

    def test_security_report_is_private_and_never_queued(self):
        status = {'generated_at': 1000, 'collector_ok': True, 'ssh_failed_5m': 51,
                  'ssh_hour': {'end': 900, 'text': '🛡 SSH • report'},
                  'events': [{'kind':'ssh_login', 'id':'a', 'time':999, 'message':'Успешный вход SSH'}]}
        with tempfile.TemporaryDirectory() as tmp:
            bot = self.engine(tmp)
            bot.config['adders'] = {43}
            bot.state['queue'] = ['🛡 SSH • old', 'Восстановлено: ssh_failed_5m', 'disk']
            with patch.object(self.bot, 'load_json', return_value=status):
                self.assertIn('report', bot.handle(self.message('/security'), 1000)[0])
                self.assertNotIn('report', bot.handle(self.message('/security', uid=43, chat=43), 1000)[0])
                bot.monitor(1000)
                bot.monitor(1001)
            self.assertEqual(bot.state['queue'], ['Успешный вход SSH', 'disk'])

    def test_bad_domain_and_future_message_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            bot=self.engine(tmp)
            for domain in ['../../etc/passwd','a;reboot','127.0.0.1','*.example.org']:
                self.assertIn('домен',bot.handle(self.message('/add '+domain),1000)[0].lower())
            self.assertIn('устар',bot.handle(self.message('/add example.org',date=1200),1000)[0])

    def test_telegram_error_sanitized_and_heartbeat_restrictions(self):
        with patch.object(self.bot.urllib.request,'urlopen',side_effect=OSError('https://api.telegram.org/bot123:SECRET')):
            with self.assertRaises(RuntimeError) as ctx:
                self.bot.telegram_call('123:SECRET','getMe',{})
            self.assertNotIn('SECRET',str(ctx.exception))
            self.assertNotIn('http',str(ctx.exception))
        good='https://hc-ping.com/12345678-1234-1234-1234-123456789abc'
        self.assertTrue(self.bot.valid_heartbeat(good))
        for bad in [good+'/fail',good+'?x=1',good.replace('hc-ping.com','hc-ping.com.evil'),good.replace('https','http')]:
            self.assertFalse(self.bot.valid_heartbeat(bad))
        self.assertTrue(self.bot.heartbeat_ready({'generated_at':990,'collector_ok':True},1000,True))
        self.assertFalse(self.bot.heartbeat_ready({'generated_at':700,'collector_ok':True},1000,True))
        self.assertFalse(self.bot.heartbeat_ready({'generated_at':990,'collector_ok':False},1000,True))
        self.assertFalse(self.bot.heartbeat_ready({'generated_at':990,'collector_ok':True},1000,False))

    def test_stream_parser_ignores_scan_and_counts_bytes_correctly(self):
        record={'time':'2026-11-04T12:00:00+00:00','client':'1.2.3.4','sni':'example.org','status':502,'bytes_in':25,'bytes_out':50,'duration':1,'upstream':'1.1.1.1:443'}
        event=self.collector.parse_stream(json.dumps(record))
        self.assertTrue(event['error'])
        self.assertEqual(event['bytes_in'],25)
        record['upstream']='127.0.0.1:1'
        self.assertIsNone(self.collector.parse_stream(json.dumps(record)))
        self.assertIsNone(self.collector.parse_stream('garbage'))

    def test_bounded_incremental_reader_rotation_and_partial_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=pathlib.Path(tmp)/'log'
            path.write_text('one\ntwo\npar')
            lines,cursor,truncated=self.collector.read_incremental(path,{},64)
            self.assertEqual(lines,['one','two'])
            with path.open('a') as out:out.write('tial\n')
            lines,cursor,truncated=self.collector.read_incremental(path,cursor,64)
            self.assertEqual(lines,['partial'])
            path.rename(path.with_suffix('.1'))
            path.write_text('new\n')
            lines,cursor,truncated=self.collector.read_incremental(path,cursor,64)
            self.assertEqual(lines,['new'])
            path.write_text('x'*100+'\nlast\n')
            lines,cursor,truncated=self.collector.read_incremental(path,cursor,16)
            self.assertTrue(truncated)
            self.assertIn('last',lines)

    def test_alert_dedup_recovery_cpu_sustained_and_stale(self):
        status={'generated_at':1000,'collector_ok':True,'boot_id':'boot1','services':{'nginx':'active','named':'active','ssh':'active'},'disk_pct':10,'memory_pct':10,'cpu_pct':95,'ssh_failed_5m':30,'upstream_errors_5m':10,'events':[]}
        state={}
        first=self.bot.evaluate_alerts(status,state,1000)
        self.assertFalse(any('SSH' in s for s in first))
        self.assertTrue(any('upstream' in s for s in first))
        self.assertFalse(any('CPU' in s for s in first))
        self.assertEqual(self.bot.evaluate_alerts(status,state,1001),[])
        status['generated_at']=1060
        self.bot.evaluate_alerts(status,state,1060)
        status['generated_at']=1120
        self.assertTrue(any('CPU' in s for s in self.bot.evaluate_alerts(status,state,1120)))
        status.update(cpu_pct=10,ssh_failed_5m=0,upstream_errors_5m=0)
        self.assertTrue(any('Восстанов' in s for s in self.bot.evaluate_alerts(status,state,1121)))
        self.assertTrue(any('устар' in s for s in self.bot.evaluate_alerts(status,state,1400)))
        self.assertEqual(self.bot.evaluate_alerts(status,state,1401),[])

    def test_failed_alert_send_retains_bounded_queue(self):
        with tempfile.TemporaryDirectory() as tmp:
            bot=self.engine(tmp)
            bot.state['queue']=['message']
            with patch.object(self.bot,'telegram_call',side_effect=RuntimeError('Telegram недоступен')):
                bot.flush_alerts(1000)
            self.assertEqual(bot.state['queue'],['message'])
            with patch.object(self.bot,'telegram_call',return_value={}):
                bot.flush_alerts(1061)
            self.assertEqual(bot.state['queue'],[])




class RegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bot = importlib.import_module('bot')
        cls.collector = importlib.import_module('collector')

    def test_event_dedup_retains_recent_ids_not_lexical_ids(self):
        state={}
        status={'generated_at':1000,'collector_ok':True,'boot_id':'one','events':[]}
        for prefix in ['z','y','a']:
            status['events']=[{'id':prefix+str(i),'time':1000,'message':prefix+str(i)} for i in range(100)]
            self.bot.evaluate_alerts(status,state,1000)
        self.assertEqual(self.bot.evaluate_alerts(status,state,1000),[])

    def test_journal_expired_cursor_fallback_keeps_complete_unit_args(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=pathlib.Path(tmp)
            (directory/'state.json').write_text(json.dumps({'journal_cursor':'expired'}))
            journal_calls=[]
            def command(args,timeout=12):
                if args[0]=='journalctl':
                    journal_calls.append(args)
                    if '--after-cursor' in args:
                        raise RuntimeError('expired')
                    for index,item in enumerate(args):
                        if item=='-u':
                            self.assertTrue(args[index+1].endswith('.service'))
                    return ''
                return 'active\n' if args[0]=='systemctl' else ''
            import types
            fake_group=types.SimpleNamespace(getgrnam=lambda _: types.SimpleNamespace(gr_gid=0))
            with patch.object(self.collector,'STATE',directory), patch.object(self.collector,'command',command), patch.object(self.collector,'fingerprint',return_value={}), patch.dict(sys.modules,{'grp':fake_group}), patch.object(self.collector.os,'chown',create=True):
                with patch.object(self.collector, 'ssh_hour', return_value={}):
                    self.collector.collect(1000)
            self.assertEqual(len(journal_calls),2)

class LifecycleTests(unittest.TestCase):
    def test_unconfigured_bot_waits_logs_once_and_never_polls(self):
        bot=importlib.import_module('bot')
        class StopTest(Exception):pass
        with patch.object(bot,'load_json',return_value={}), patch.object(bot.time,'sleep',side_effect=[None,StopTest]), patch.object(bot.logging,'info') as log, patch.object(bot,'telegram_call') as api:
            with self.assertRaises(StopTest):bot.main()
            self.assertEqual(log.call_count,1)
            api.assert_not_called()

    def test_boot_and_gap_recovery_and_service_failures(self):
        bot=importlib.import_module('bot')
        state={}
        status={'generated_at':1000,'collector_ok':True,'boot_id':'one','services':{'nginx':'active'}}
        self.assertEqual(bot.evaluate_alerts(status,state,1000),[])
        status.update(generated_at=1500,boot_id='two',services={'nginx':'failed'})
        alerts=bot.evaluate_alerts(status,state,1500)
        self.assertEqual(len(alerts),3)
        self.assertEqual(bot.evaluate_alerts(status,state,1501),[])
        status['services']['nginx']='active'
        self.assertTrue(any('Восстановлено' in x for x in bot.evaluate_alerts(status,state,1502)))

if __name__=='__main__':unittest.main()



