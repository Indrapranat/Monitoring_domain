"""Test Fase 2: prioritas penanganan dengan machine learning (Decision Tree per jenis masalah).

Jalankan dari root project:  env\\Scripts\\python.exe -m unittest discover -s tests -v
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'app'))

import priority  # noqa: E402
from test_app import DOWN, SEED_MODEL, AppTestCase  # noqa: E402
from test_security import log_line  # noqa: E402

import app as monitoring  # noqa: E402
from app import Incident, PriorityLabel, SecurityEvent, db  # noqa: E402


def case(kind, **values):
    base = dict(kind=kind, severity_rank=2, hits=1, duration_min=0, repeat_24h=0,
                server_error_ratio=0, ok_ratio=1, crs_rules=0)
    base.update(values)
    return base


class PriorityModelTest(unittest.TestCase):
    model, info = SEED_MODEL

    def test_seed_dataset(self):
        seed = priority.load_seed_cases()
        self.assertEqual(len(seed), 1600)
        self.assertEqual({c['kind'] for c in seed}, set(priority.KINDS))
        self.assertTrue(all(c['label'] == priority.expert_label(c) for c in seed))

    def test_one_small_tree_per_kind(self):
        self.assertEqual(set(self.model), set(priority.KINDS))
        self.assertTrue(all(t.get_depth() <= priority.MAX_DEPTH for t in self.model.values()))
        self.assertGreaterEqual(self.info['cv_accuracy'], 0.95)

    KEY_CASES = [
        ('SQLi 1 rule, respons normal (kandidat false positive)', case('sqli', crs_rules=1), 'P3'),
        ('SQLi 2 rule, respons normal', case('sqli', crs_rules=2), 'P2'),
        ('SQLi dibalas error 500', case('sqli', hits=5, crs_rules=6, server_error_ratio=0.6, ok_ratio=0.4), 'P1'),
        ('Brute force 8x', case('brute_force', hits=8), 'P3'),
        ('Brute force 80x', case('brute_force', hits=80), 'P1'),
        ('Flood 130, server normal', case('flood', hits=130), 'P3'),
        ('Flood 200, server error 30%', case('flood', hits=200, server_error_ratio=0.3, ok_ratio=0.7), 'P1'),
        ('Situs mati 2 menit', case('down', hits=3, duration_min=2, server_error_ratio=1, ok_ratio=0), 'P2'),
        ('Situs mati 15 menit', case('down', hits=15, duration_min=15, server_error_ratio=1, ok_ratio=0), 'P1'),
        ('Lambat 5 menit', case('slow', severity_rank=1, hits=5, duration_min=5, ok_ratio=0), 'P3'),
    ]

    def test_key_cases(self):
        for name, c, expected in self.KEY_CASES:
            with self.subTest(name):
                label, confidence, path = priority.predict(self.model, c)
                self.assertEqual(label, expected)
                self.assertTrue(path)  # jalur keputusan bisa dijelaskan

    def test_recommendation_is_specific(self):
        text = priority.recommend(case('sqli', crs_rules=6, server_error_ratio=0.5), 'P1',
                                  {'ip': '203.0.113.9', 'path': '/produk', 'params': ['id']})
        self.assertIn('203.0.113.9', text)
        self.assertIn('id', text)
        self.assertIn('5xx', text)


class TreeDiagramTest(unittest.TestCase):
    model = SEED_MODEL[0]

    def test_tree_dict_matches_text_tree(self):
        for kind, tree in self.model.items():
            with self.subTest(kind):
                graph = priority.tree_to_dict(tree)

                def count(node):
                    return 1 if 'label' in node else count(node['yes']) + count(node['no'])
                self.assertEqual(count(graph), tree.get_n_leaves())
                self.assertEqual(graph['n'], tree.tree_.n_node_samples[0])

    def test_conditions_are_readable(self):
        text = priority.tree_to_dict(self.model['sqli'])['text']
        self.assertTrue(text.endswith('?') and '≤' in text)
        self.assertNotIn('0.0', text)  # rasio tampil sebagai persen, bukan desimal mentah

    def test_visited_nodes_follow_prediction_path(self):
        c = case('sqli', crs_rules=2)
        nodes = priority.visited_nodes(self.model, c)
        graph = priority.tree_to_dict(self.model['sqli'])
        walked, node = [], graph
        while True:
            walked.append(node['id'])
            if 'label' in node:
                break
            node = node['yes'] if priority.vectorize(c)[priority.FEATURE_NAMES.index(
                next(n for n in priority.FEATURE_NAMES if priority.TREE_SHORT[n] in node['text']))] <= float(
                self.model['sqli'].tree_.threshold[node['id']]) else node['no']
        self.assertEqual(nodes, walked)
        self.assertEqual(node['label'], priority.predict(self.model, c)[0])


class PriorityIntegrationTest(AppTestCase):
    def setUp(self):
        super().setUp()
        self.domain = self.add_domain()
        self.domain.agent_token = 'token-uji'
        db.session.commit()

    def ingest(self, lines):
        return self.client.post('/api/agent/ingest', json={'lines': lines}, headers={'X-Agent-Token': 'token-uji'})

    def test_incident_gets_priority_that_rises_with_duration(self):
        for i in range(3):
            self.run_check(self.domain, DOWN, i)
        inc = Incident.query.one()
        self.assertEqual((inc.priority, inc.priority_source), ('P2', 'model'))
        self.assertIn('contoh.test', inc.recommendation)
        for i in range(3, 20):  # gangguan berlanjut sampai 19 menit
            self.run_check(self.domain, DOWN, i)
        self.assertEqual(inc.priority, 'P1')

    def test_sqli_answered_with_500_is_p1(self):
        lines = [log_line(ip='198.51.100.9', path=p, status=500) for p in
                 ["/produk?id=1'%20OR%20'1'='1", '/produk?id=1%20UNION%20SELECT%20null,version()']]
        self.ingest(lines)
        event = SecurityEvent.query.one()
        self.assertEqual(event.priority, 'P1')
        self.assertIn('198.51.100.9', event.recommendation)

    def test_weak_sqli_match_with_normal_response_is_p3(self):
        self.ingest([log_line(ip='10.0.0.7', path='/cari?q=1+or+2+kamar', status=200)])
        event = SecurityEvent.query.one()
        self.assertEqual(event.evidence, 'CRS 942390')
        self.assertEqual(event.priority, 'P3')

    def test_admin_correction_is_kept_and_used_for_training(self):
        self.ingest([log_line(ip='10.0.0.7', path='/cari?q=1+or+2+kamar', status=200)])
        event = SecurityEvent.query.one()
        self.login()
        self.client.post('/priority/label', data={'source': 'security', 'id': event.id, 'label': 'P2'})
        self.assertEqual((event.priority, event.priority_source), ('P2', 'admin'))
        label = PriorityLabel.query.one()
        self.assertEqual((label.source_type, label.label), ('security', 'P2'))

        self.client.post('/priority/retrain')
        self.assertEqual(monitoring.priority_state['info']['n_admin'], 1)
        self.assertTrue(os.path.isfile(monitoring.PRIORITY_MODEL_FILE))
        db.session.refresh(event)
        self.assertEqual((event.priority, event.priority_source), ('P2', 'admin'))  # tidak ditimpa model

    def test_telegram_includes_priority_and_raise_notice(self):
        for i in range(3):
            self.run_check(self.domain, DOWN, i)
        self.assertIn('Prioritas: <b>P2', self.sent[0])
        self.assertIn('Saran:', self.sent[0])
        for i in range(3, 20):
            self.run_check(self.domain, DOWN, i)
        raised = [m for m in self.sent if 'PRIORITAS NAIK' in m]
        self.assertEqual(len(raised), 1)  # sekali saja saat naik ke P1
        self.assertIn('P1', raised[0])

    def test_pages_render(self):
        for i in range(3):
            self.run_check(self.domain, DOWN, i)
        self.ingest([log_line(ip='10.0.0.7', path='/cari?q=1+or+2+kamar', status=200)])
        self.login()
        self.assertIn('class="tree-svg"', self.client.get('/priority').get_data(as_text=True))
        for url in ['/priority', '/priority?simulate=1&kind=sqli&hits=5&crs_rules=6&server_error_ratio=0.5',
                    '/crs', '/dashboard', '/incidents', '/security']:
            with self.subTest(url):
                self.assertEqual(self.client.get(url).status_code, 200)
        dashboard = self.client.get('/dashboard').get_data(as_text=True)
        self.assertIn('Perlu ditangani', dashboard)
        self.assertIn(Incident.query.one().recommendation, dashboard)
        crs_page = self.client.get('/crs').get_data(as_text=True)
        self.assertIn('942100', crs_page)
        self.assertIn('butuh libinjection', crs_page)

    def test_invalid_label_rejected(self):
        self.login()
        self.client.post('/priority/label', data={'source': 'security', 'id': '1', 'label': 'P9'})
        self.assertEqual(PriorityLabel.query.count(), 0)


if __name__ == '__main__':
    unittest.main()
