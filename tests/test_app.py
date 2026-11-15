"""Integration test aplikasi Flask memakai SQLite di memori (database MySQL tidak disentuh).

Request HTTP ke domain dan pengiriman Telegram diganti tiruan (mock).
Jalankan dari root project:  env\\Scripts\\python.exe -m unittest discover -s tests -v
"""
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from unittest import mock

os.environ['DATABASE_URL'] = 'sqlite://'
os.environ['DEV_MODE'] = 'true'
os.environ['CONFIRM_CHECKS'] = '3'
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'app'))

import app as monitoring  # noqa: E402
from app import Domain, DomainHistory, Incident, app, db  # noqa: E402

# Model prioritas: dilatih sekali dari data awal, file model ditulis ke folder sementara
monitoring.INSTANCE_DIR = tempfile.mkdtemp(prefix='monitoring-test-')
monitoring.PRIORITY_MODEL_FILE = os.path.join(monitoring.INSTANCE_DIR, 'priority_model.joblib')
monitoring.logos.CACHE_DIR = os.path.join(monitoring.INSTANCE_DIR, 'logos')
SEED_MODEL = monitoring.priority_engine.train(monitoring.priority_engine.load_seed_cases())

OK = {'status_code': 200, 'response_time_ms': 300, 'error_type': 'none'}
SLOW = {'status_code': 200, 'response_time_ms': 5000, 'error_type': 'none'}
DOWN = {'status_code': None, 'response_time_ms': None, 'error_type': 'timeout'}


class AppTestCase(unittest.TestCase):
    def setUp(self):
        app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.ctx = app.app_context()
        self.ctx.push()
        db.drop_all()
        db.create_all()
        monitoring.seed_rules()
        monitoring.login_failures.clear()
        monitoring.priority_state.update(model=SEED_MODEL[0], info=SEED_MODEL[1])
        self.sent = []
        patcher = mock.patch.object(monitoring, 'send_telegram_notification',
                                    side_effect=lambda msg: self.sent.append(msg) or True)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.client = app.test_client()

    def tearDown(self):
        db.session.remove()
        self.ctx.pop()

    def add_domain(self, url='http://contoh.test'):
        d = Domain(nomor=1, nama=url, status='Normal', fail_streak=0)
        db.session.add(d)
        db.session.commit()
        return d

    def run_check(self, domain, facts, minutes=0):
        now = datetime(2026, 10, 24, 10, 0) + timedelta(minutes=minutes)
        monitoring.record_check(domain, facts, monitoring.load_rules(), now=now)
        db.session.commit()

    def login(self):
        self.client.post('/dev-login')


class IncidentFlowTest(AppTestCase):
    def test_incident_opens_only_after_confirmation(self):
        d = self.add_domain()
        self.run_check(d, DOWN, 0)
        self.run_check(d, DOWN, 1)
        self.assertEqual(Incident.query.count(), 0, 'belum boleh ada insiden sebelum 3x gagal')
        self.assertEqual(self.sent, [])

        self.run_check(d, DOWN, 2)
        inc = Incident.query.one()
        self.assertEqual(inc.severity, 'Critical')
        self.assertEqual(inc.rule_code, 'R01')
        self.assertEqual(inc.started_at, datetime(2026, 10, 24, 10, 0), 'mulai = gagal pertama')
        self.assertIsNotNone(inc.notified_at)
        self.assertEqual(len(self.sent), 1)
        self.assertIn('CRITICAL', self.sent[0])

        self.run_check(d, DOWN, 3)
        self.assertEqual(len(self.sent), 1, 'tidak ada notifikasi berulang untuk insiden yang sama')

    def test_single_failure_does_not_alert(self):
        d = self.add_domain()
        self.run_check(d, DOWN, 0)
        self.run_check(d, OK, 1)
        self.assertEqual(Incident.query.count(), 0)
        self.assertEqual(d.fail_streak, 0)
        self.assertEqual(self.sent, [])

    def test_escalation_and_recovery(self):
        d = self.add_domain()
        for i in range(3):
            self.run_check(d, SLOW, i)
        inc = Incident.query.one()
        self.assertEqual(inc.severity, 'Warning')

        self.run_check(d, DOWN, 3)
        self.assertEqual(inc.severity, 'Critical')
        self.assertIn('ESKALASI', self.sent[-1])

        self.run_check(d, OK, 4)
        self.assertEqual(inc.resolved_at, datetime(2026, 10, 24, 10, 4))
        self.assertIn('PULIH', self.sent[-1])
        self.assertEqual(len(self.sent), 3)
        self.assertEqual(d.status, 'Normal')

    def test_history_records_classification(self):
        d = self.add_domain()
        self.run_check(d, SLOW, 0)
        h = DomainHistory.query.one()
        self.assertEqual((h.status, h.rule_code, h.response_time_ms, h.http_status), ('Warning', 'R04', 5000, '200'))


class SecurityTest(AppTestCase):
    def test_pages_require_login(self):
        for url in ['/dashboard', '/incidents', '/reports', '/rules', '/add_domain', '/users/new']:
            with self.subTest(url):
                self.assertEqual(self.client.get(url).status_code, 302)

    def test_register_removed(self):
        self.assertEqual(self.client.get('/register').status_code, 404)

    def test_csrf_required(self):
        app.config['WTF_CSRF_ENABLED'] = True
        self.assertEqual(self.client.post('/login', data={'username': 'x', 'password': 'y'}).status_code, 400)

    def test_login_rate_limit(self):
        for _ in range(monitoring.LOGIN_MAX_FAILS):
            self.client.post('/login', data={'username': 'x', 'password': 'salah'})
        resp = self.client.post('/login', data={'username': 'x', 'password': 'salah'})
        self.assertEqual(resp.status_code, 429)


class PagesTest(AppTestCase):
    def test_all_pages_render(self):
        d = self.add_domain()
        for i, f in enumerate([OK, SLOW, DOWN, DOWN, DOWN]):
            self.run_check(d, f, i)
        self.login()
        for url in ['/dashboard', f'/domain-history/{d.id}', f'/edit-domain/{d.id}', '/incidents',
                    '/incidents?state=open', '/rules', '/rules/new', '/rules/1/edit',
                    '/rules?simulate=1&sim_code=503&sim_rt=100&sim_error=none', '/reports',
                    '/reports?start=2026-10-01&end=2026-10-31', '/add_domain', '/users/new', '/api/domain-status']:
            with self.subTest(url):
                self.assertEqual(self.client.get(url).status_code, 200)

    def test_simulator_shows_result(self):
        self.login()
        html = self.client.get('/rules?simulate=1&sim_code=404&sim_rt=100&sim_error=none').get_data(as_text=True)
        self.assertIn('R03 Client error (4xx)', html)

    def test_report_csv(self):
        d = self.add_domain()
        self.run_check(d, OK, 0)
        self.login()
        resp = self.client.get('/reports?start=2026-10-24&end=2026-10-24&format=csv')
        self.assertEqual(resp.mimetype, 'text/csv')
        self.assertIn('http://contoh.test,1,1,0,0,100.0', resp.get_data(as_text=True))

    def test_rule_crud(self):
        self.login()
        self.client.post('/rules/new', data={
            'code': 'R06', 'name': 'Sangat lambat', 'severity': 'Critical', 'priority': '35', 'enabled': '1',
            'metric': ['response_time_ms', ''], 'op': ['gt', 'eq'], 'value': ['8000', ''],
        })
        rule = monitoring.Rule.query.filter_by(code='R06').one()
        self.assertEqual(rule.condition_list, [{'metric': 'response_time_ms', 'op': 'gt', 'value': '8000'}])
        d = self.add_domain()
        self.run_check(d, {'status_code': 200, 'response_time_ms': 9000, 'error_type': 'none'})
        self.assertEqual(d.status, 'Critical')


class ManageDomainsTest(AppTestCase):
    def setUp(self):
        super().setUp()
        self.login()

    def test_manage_page_lists_domains_with_actions(self):
        d = self.add_domain('https://satu.test')
        html = self.client.get('/add_domain').get_data(as_text=True)
        self.assertIn('Kelola Domain', html)
        self.assertIn('Daftar domain (1)', html)
        self.assertIn(f'/edit-domain/{d.id}?next=kelola', html)
        self.assertIn('js-delete', html)

    def test_add_stays_on_manage_page_and_validates_number(self):
        with mock.patch.object(monitoring, 'probe', return_value=OK):
            resp = self.client.post('/add_domain', data={'nama': 'baru.test'})
        self.assertTrue(resp.headers['Location'].endswith('/add_domain'))
        self.assertEqual(Domain.query.one().nama, 'http://baru.test')
        self.client.post('/add_domain', data={'nama': 'lain.test', 'nomor': 'abc'})
        self.assertEqual(Domain.query.count(), 1)  # nomor tidak valid ditolak

    def test_edit_url_and_number_returns_to_manage_page(self):
        d = self.add_domain('http://lama.test')
        with mock.patch.object(monitoring, 'probe', return_value=OK):
            resp = self.client.post(f'/edit-domain/{d.id}', data={'domain': 'https://baru.test', 'nomor': '7', 'next': 'kelola'})
        self.assertTrue(resp.headers['Location'].endswith('/add_domain'))
        self.assertEqual((d.nama, d.nomor), ('https://baru.test', 7))

    def test_delete_domain_removes_everything(self):
        d = self.add_domain()
        self.run_check(d, DOWN, 0)
        self.assertEqual(self.client.delete(f'/delete-domain/{d.id}').status_code, 200)
        self.assertEqual((Domain.query.count(), DomainHistory.query.count()), (0, 0))


class SeedDomainsTest(AppTestCase):
    def setUp(self):
        super().setUp()
        self.flag = os.path.join(monitoring.INSTANCE_DIR, 'domains_seeded')
        if os.path.exists(self.flag):
            os.remove(self.flag)

    def test_fresh_install_gets_starter_list_once(self):
        self.assertEqual(monitoring.seed_domains(), 14)
        first = Domain.query.order_by(Domain.nomor).first()
        self.assertEqual((first.nomor, first.nama, first.status), (1, 'https://site.undipa.ac.id', 'Normal'))
        self.assertEqual(Domain.query.count(), 14)
        # dihapus sengaja oleh admin -> tidak muncul lagi saat restart
        Domain.query.delete()
        db.session.commit()
        self.assertEqual(monitoring.seed_domains(), 0)
        self.assertEqual(Domain.query.count(), 0)

    def test_existing_domains_are_never_touched(self):
        self.add_domain('http://milik-sendiri.test')
        self.assertEqual(monitoring.seed_domains(), 0)
        self.assertEqual([d.nama for d in Domain.query], ['http://milik-sendiri.test'])
        self.assertTrue(os.path.exists(self.flag))  # tidak akan diisi lagi walau nanti dikosongkan

    def test_can_be_disabled(self):
        with mock.patch.dict(os.environ, {'SEED_DOMAINS': 'false'}):
            self.assertEqual(monitoring.seed_domains(), 0)
        self.assertEqual(Domain.query.count(), 0)


class EditDomainTest(AppTestCase):
    def test_changing_url_closes_old_incident_silently(self):
        d = self.add_domain('http://domain-lama.test')
        for i in range(3):
            self.run_check(d, DOWN, i)
        self.assertEqual(Incident.query.filter_by(resolved_at=None).count(), 1)
        sent_before = len(self.sent)
        self.login()
        with mock.patch.object(monitoring, 'probe', return_value=OK):
            self.client.post(f'/edit-domain/{d.id}', data={'domain': 'https://domain-baru.test'})
        self.assertEqual(d.nama, 'https://domain-baru.test')
        self.assertEqual(Incident.query.filter_by(resolved_at=None).count(), 0)
        self.assertEqual((d.fail_streak, d.status), (0, 'Normal'))
        self.assertEqual(len(self.sent), sent_before)  # tidak ada notifikasi "PULIH" palsu


class LiveMonitorTest(AppTestCase):
    def test_login_lands_on_live_monitor(self):
        resp = self.client.post('/dev-login')
        self.assertTrue(resp.headers['Location'].endswith('/live'))
        self.assertIn('Monitor Langsung', self.client.get('/live').get_data(as_text=True))

    def test_api_live_payload(self):
        d = self.add_domain()
        for i, f in enumerate([OK, SLOW, DOWN, DOWN, DOWN]):
            self.run_check(d, f, i)
        self.login()
        data = self.client.get('/api/live').get_json()
        card = data['domains'][0]
        self.assertEqual((card['name'], card['status'], card['http']), ('contoh.test', 'Critical', 'Timeout'))
        self.assertEqual([h['status'] for h in card['history']], ['Normal', 'Warning', 'Critical', 'Critical', 'Critical'])
        self.assertEqual(card['incident']['priority'], 'P2')
        self.assertTrue(card['incident']['recommendation'])
        self.assertEqual(data['interval'], monitoring.CHECK_INTERVAL_SECONDS)

    def test_check_single_domain_now(self):
        d = self.add_domain()
        self.login()
        with mock.patch.object(monitoring, 'probe', return_value=OK):
            body = self.client.post(f'/domains/{d.id}/check').get_json()
        self.assertEqual((body['status'], body['http'], body['response_ms']), ('Normal', '200', 300))
        self.assertEqual(DomainHistory.query.count(), 1)


if __name__ == '__main__':
    unittest.main()
