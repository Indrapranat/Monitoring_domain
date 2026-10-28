"""Test Iterasi 4: parser access log, signature SQL injection, dan deteksi serangan via log agent.

Jalankan dari root project:  env\\Scripts\\python.exe -m unittest discover -s tests -v
"""
import os
import sys
import unittest
from datetime import datetime, timedelta

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'app'))

import security  # noqa: E402
from test_app import AppTestCase  # noqa: E402  (SQLite di memori + Telegram tiruan)

import app as monitoring  # noqa: E402
from app import AccessLog, SecurityEvent, db  # noqa: E402

BASE = datetime(2026, 10, 24, 10, 0, 0)


def log_line(ip='203.0.113.7', ts=BASE, method='GET', path='/', status=200, ua='Mozilla/5.0'):
    stamp = ts.astimezone().strftime('%d/%b/%Y:%H:%M:%S %z')
    return f'{ip} - - [{stamp}] "{method} {path} HTTP/1.1" {status} 512 "-" "{ua}"'


class ParserTest(unittest.TestCase):
    def test_combined_line(self):
        e = security.parse_line('::1 - - [24/Oct/2026:22:00:28 +0800] "POST /wp-login.php HTTP/1.1" 403 298 "-" "curl/8.8.0"')
        self.assertEqual((e['ip'], e['method'], e['path'], e['status']), ('::1', 'POST', '/wp-login.php', 403))
        self.assertTrue(e['is_login'])
        self.assertEqual(e['user_agent'], 'curl/8.8.0')

    def test_common_format_without_user_agent(self):
        e = security.parse_line('10.0.0.1 - - [24/Oct/2026:22:00:28 +0700] "GET /index.html HTTP/1.0" 200 10')
        self.assertEqual(e['path'], '/index.html')

    def test_garbage_is_ignored(self):
        self.assertIsNone(security.parse_line('bukan baris log'))
        self.assertIsNone(security.parse_line(''))

    def test_login_detection(self):
        self.assertTrue(security.is_login_request('POST', '/login'))
        self.assertTrue(security.is_login_request('POST', '/user/signin?next=/'))
        self.assertFalse(security.is_login_request('GET', '/login'))
        self.assertFalse(security.is_login_request('POST', '/komentar'))


class CrsSqlInjectionTest(unittest.TestCase):
    """Deteksi SQL injection dengan rule resmi OWASP CRS 942."""
    MALICIOUS = [
        "/produk?id=1' OR '1'='1",
        "/produk?id=1%27%20OR%201%3D1--",
        "/produk?id=1 UNION SELECT username,password FROM users",
        "/produk?id=1+union+all+select+null,version()",
        "/cari?q=x'; DROP TABLE users;--",
        "/produk?id=1 AND SLEEP(5)",
        "/produk?id=1 or 1=1",
        "/item?id=1%2527%20or%201=1--",
        "/x?id=(select table_name from information_schema.tables)",
        "/login?user=admin'--",
        "/produk?id=1;waitfor delay %270:0:5%27--",
        "/p?id=1 and extractvalue(1,concat(0x7e,version()))",
    ]
    BENIGN = [
        "/produk?id=15",
        "/cari?q=laptop+asus+i5",
        "/berita/union-pekerja-demo-hari-ini",
        "/blog?sort=terbaru&page=2",
        "/profil?nama=O'Brien",
        "/cari?q=select+laptop+terbaik",
        "/assets/app.js?v=3",
        "/search?q=rock+and+roll",
        "/artikel?judul=from+zero+to+hero",
        "/form?email=budi%40mail.com&tel=08123",
    ]

    def test_official_crs_rules_loaded(self):
        self.assertEqual(security.CRS['version'], '4.30.0')
        self.assertEqual(len(security.CRS['rules']), 60)
        unsupported = {r['id'] for r in security.CRS['rules'] if r.get('unsupported')}
        self.assertEqual(unsupported, {942100, 942101})  # libinjection
        self.assertTrue(all('compiled' in r for r in security.CRS['rules'] if r['operator'] == '@rx'))

    def test_malicious_detected(self):
        for path in self.MALICIOUS:
            with self.subTest(path):
                self.assertTrue(security.crs_sqli_matches(path, level=2))

    def test_benign_not_detected(self):
        for path in self.BENIGN:
            with self.subTest(path):
                self.assertEqual(security.crs_sqli_matches(path, level=2), [])

    def test_tautology_needs_pl2_without_libinjection(self):
        path = "/produk?id=1' OR '1'='1"
        self.assertEqual(security.crs_sqli_matches(path, level=1), [])
        self.assertIn(942130, security.crs_sqli_matches(path, level=2))

    def test_chained_rule_942130_compares_both_sides(self):
        self.assertIn(942130, security.crs_sqli_matches('/p?id=1 or 1=1', level=2))      # tautologi
        self.assertNotIn(942130, security.crs_sqli_matches('/p?id=1 or 1=2', level=2))   # bukan tautologi

    def test_parse_line_records_crs_ids(self):
        e = security.parse_line(log_line(path='/p?id=1%20union%20select%20null,version()'))
        self.assertIn('942190', e['sqli'].split(','))
        self.assertIsNone(security.parse_line(log_line(path='/p?id=7'))['sqli'])


class AgentIngestTest(AppTestCase):
    def setUp(self):
        super().setUp()
        self.domain = self.add_domain()
        self.domain.agent_token = 'token-uji'
        db.session.commit()

    def ingest(self, lines, token='token-uji'):
        return self.client.post('/api/agent/ingest', json={'lines': lines}, headers={'X-Agent-Token': token})

    def test_invalid_token_rejected(self):
        self.assertEqual(self.ingest([log_line()], token='salah').status_code, 401)
        self.assertEqual(self.client.post('/api/agent/ingest', json={'lines': []}).status_code, 401)

    def test_bad_payload(self):
        self.assertEqual(self.client.post('/api/agent/ingest', json={'x': 1},
                                          headers={'X-Agent-Token': 'token-uji'}).status_code, 400)

    def test_brute_force_detected_once(self):
        lines = [log_line(method='POST', path='/login', ts=BASE + timedelta(seconds=i * 5)) for i in range(12)]
        body = self.ingest(lines).get_json()
        self.assertEqual(body['parsed'], 12)
        self.assertEqual([e['rule'] for e in body['events']], ['S01'])
        event = SecurityEvent.query.one()
        self.assertEqual((event.ip, event.hits, event.first_seen), ('203.0.113.7', 12, BASE))
        self.assertIsNotNone(event.notified_at)
        self.assertIn('INDIKASI SERANGAN', self.sent[-1])

        # Percobaan lanjutan dalam masa cooldown: kejadian diperbarui, tidak ada notifikasi baru
        more = [log_line(method='POST', path='/login', ts=BASE + timedelta(seconds=70 + i)) for i in range(3)]
        self.assertEqual(self.ingest(more).get_json()['events'], [])
        self.assertEqual(SecurityEvent.query.count(), 1)
        self.assertEqual(len(self.sent), 1)

    def test_below_threshold_not_detected(self):
        lines = [log_line(method='POST', path='/login', ts=BASE + timedelta(seconds=i * 20)) for i in range(5)]
        self.assertEqual(self.ingest(lines).get_json()['events'], [])

    def test_sqli_and_flood_and_benign(self):
        sqli = [log_line(ip='198.51.100.9', path="/produk?id=1'%20OR%20'1'='1")]
        flood = [log_line(ip='198.51.100.20', ts=BASE + timedelta(milliseconds=300 * i)) for i in range(130)]
        benign = [log_line(ip='10.0.0.5', path=f'/berita/{i}', ts=BASE + timedelta(seconds=i * 3)) for i in range(40)]
        events = self.ingest(sqli + flood + benign).get_json()['events']
        found = {(e['ip'], e['rule']) for e in events}
        self.assertEqual(found, {('198.51.100.9', 'S04'), ('198.51.100.20', 'S03')})
        sqli_event = SecurityEvent.query.filter_by(rule_code='S04').one()
        self.assertTrue(sqli_event.evidence.startswith('CRS 942'))
        sqli_messages = [m for m in self.sent if 'S04' in m]
        self.assertEqual(len(sqli_messages), 1)
        self.assertIn('Rule: CRS 942', sqli_messages[0])
        self.assertEqual(AccessLog.query.count(), 171)

    def test_rule_threshold_is_editable(self):
        rule = monitoring.Rule.query.filter_by(code='S01').one()
        rule.conditions = '[{"metric": "login_attempts_5m", "op": "gte", "value": "3"}]'
        db.session.commit()
        lines = [log_line(method='POST', path='/login', ts=BASE + timedelta(seconds=i)) for i in range(3)]
        self.assertEqual([e['rule'] for e in self.ingest(lines).get_json()['events']], ['S01'])

    def test_security_pages_render(self):
        self.ingest([log_line(path='/x?id=1 union select 1')])
        self.login()
        for url in ['/security', '/security?range=24h', f'/edit-domain/{self.domain.id}', '/dashboard',
                    f'/domain-history/{self.domain.id}', '/reports', '/rules', '/rules/new?category=security']:
            with self.subTest(url):
                self.assertEqual(self.client.get(url).status_code, 200)

    def test_token_generation(self):
        self.login()
        self.client.post(f'/edit-domain/{self.domain.id}/agent-token')
        self.assertNotEqual(self.domain.agent_token, 'token-uji')
        self.client.post(f'/edit-domain/{self.domain.id}/agent-token', data={'action': 'revoke'})
        self.assertIsNone(self.domain.agent_token)


if __name__ == '__main__':
    unittest.main()
