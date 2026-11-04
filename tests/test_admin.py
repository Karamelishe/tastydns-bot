import importlib.util
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


class AdminTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('admin'), 'domain helper not implemented')
        import admin
        self.a = admin

    def test_rejects_injection_ip_and_local(self):
        for domain in ['x;id', '*.example.com', '../etc/passwd', 'https://example.com',
                       '127.0.0.1', 'foo.local', 'foo.internal', 'com', 'a..com', '-a.com']:
            with self.subTest(domain=domain), self.assertRaises(ValueError):
                self.a.normalize(domain)
        self.assertEqual(self.a.normalize('Example.COM.'), 'example.com')

    def test_subdomain_covered_and_no_broadening(self):
        self.assertEqual(self.a.covered('www.example.com', ['example.com']), 'example.com')
        self.assertIsNone(self.a.covered('evil-example.com', ['example.com']))
        with self.assertRaises(ValueError):
            self.a.check_add('example.com', ['a.example.com'])

    def test_render_preserves_deny_and_local_dns(self):
        self.assertIn('default 127.0.0.1:1;', self.a.render_nginx(['example.com']))
        self.assertIn('.example.com $ssl_preread_server_name:443;', self.a.render_nginx(['example.com']))
        self.assertIn('allow-transfer { none; };', self.a.render_bind(['example.com']))

    def test_transaction_rolls_back_validation_and_reload_errors(self):
        for stage in ('validate', 'activate'):
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                old = root / 'old.conf'
                new = root / 'new.conf'
                old.write_text('original')
                checks = []
                def validate():
                    checks.append('validate')
                    if stage == 'validate':
                        raise RuntimeError('bad config')
                def activate():
                    checks.append('activate')
                    if stage == 'activate':
                        raise RuntimeError('reload failed')
                def restore():
                    self.assertEqual(old.read_text(), 'original')
                    self.assertFalse(new.exists())
                    checks.append('restore')
                with self.assertRaises(RuntimeError):
                    self.a.transaction({old: 'changed', new: 'added'}, root / 'backups',
                                       validate, activate, restore)
                self.assertEqual(old.read_text(), 'original')
                self.assertFalse(new.exists())
                self.assertIn('restore', checks)
                self.assertFalse((root / 'backups' / 'pending.json').exists())

    def test_transaction_success_and_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            file = root / 'file'
            file.write_text('before')
            self.a.transaction({file: 'after'}, root / 'backups', lambda: None, lambda: None, lambda: None)
            self.assertEqual(file.read_text(), 'after')
            self.assertFalse((root / 'backups' / 'pending.json').exists())

    def test_private_or_self_destination_is_rejected(self):
        for addr in ['10.0.0.2', '127.0.0.1', '169.254.169.254', '203.0.113.10', '::1']:
            with self.subTest(addr=addr), patch.object(self.a, 'run', return_value=addr):
                with self.assertRaises(ValueError):
                    self.a.public_destination('example.org')

    def test_pending_transaction_blocks_another_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            root.joinpath('pending.json').write_text('{}')
            with self.assertRaises(RuntimeError):
                self.a.transaction({}, root, lambda: None, lambda: None, lambda: None)

    def test_startup_recovery_restores_without_reload(self):
        import base64
        import json
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            file = root / 'config'
            file.write_text('broken')
            stat = file.stat()
            snapshot = {str(file): dict(data=base64.b64encode(b'original').decode(), mode=0o644,
                                       uid=stat.st_uid, gid=stat.st_gid)}
            root.joinpath('pending.json').write_text(json.dumps(snapshot))
            with patch.object(self.a, 'BACKUPS', root), patch.object(self.a, 'validate') as valid, patch.object(self.a, 'activate') as activate, patch.object(self.a.os, 'chown',create=True):
                self.a.execute('recover-files')
                valid.assert_called_once()
                activate.assert_not_called()
            self.assertEqual(file.read_text(), 'original')
            self.assertFalse(root.joinpath('pending.json').exists())


if __name__ == '__main__':
    unittest.main()
