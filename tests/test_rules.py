"""Unit test mesin inferensi Rule-Based System (app/rules.py).

Jalankan dari root project:  env\\Scripts\\python.exe -m unittest discover -s tests -v
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'app'))

from rules import DEFAULT_RULES, check_condition, describe_condition, evaluate  # noqa: E402


def facts(code=None, rt=None, error='none'):
    return {'status_code': code, 'response_time_ms': rt, 'error_type': error}


class DefaultRuleClassificationTest(unittest.TestCase):
    """Skenario uji klasifikasi dengan basis aturan bawaan R01–R05."""

    CASES = [
        # (deskripsi, fakta, severity yang diharapkan, aturan yang diharapkan)
        ('200 cepat', facts(200, 450), 'Normal', 'R05'),
        ('301 redirect cepat', facts(301, 800), 'Normal', 'R05'),
        ('tepat di ambang 3000 ms', facts(200, 3000), 'Normal', 'R05'),
        ('200 lambat', facts(200, 3001), 'Warning', 'R04'),
        ('404 not found', facts(404, 120), 'Warning', 'R03'),
        ('403 forbidden', facts(403, 90), 'Warning', 'R03'),
        ('500 server error', facts(500, 300), 'Critical', 'R02'),
        ('503 lambat: Critical mengalahkan Warning', facts(503, 9000), 'Critical', 'R02'),
        ('timeout', facts(error='timeout'), 'Critical', 'R01'),
        ('DNS gagal', facts(error='dns'), 'Critical', 'R01'),
        ('koneksi ditolak', facts(error='connection'), 'Critical', 'R01'),
        ('SSL bermasalah', facts(error='ssl'), 'Critical', 'R01'),
    ]

    def test_cases(self):
        for desc, f, severity, code in self.CASES:
            with self.subTest(desc):
                result = evaluate(f, DEFAULT_RULES)
                self.assertEqual(result['severity'], severity)
                self.assertEqual(result['rule']['code'], code)

    def test_no_match_falls_back_to_warning(self):
        result = evaluate(facts(102, 50), DEFAULT_RULES)  # 1xx tidak dicakup aturan mana pun
        self.assertEqual(result['severity'], 'Warning')
        self.assertIsNone(result['rule'])

    def test_disabled_rule_is_ignored(self):
        rules = [dict(r, enabled=(r['code'] != 'R04')) for r in DEFAULT_RULES]
        result = evaluate(facts(200, 5000), rules)
        self.assertEqual(result['severity'], 'Warning')  # tidak ada yang cocok -> fallback
        self.assertIsNone(result['rule'])


class ConflictResolutionTest(unittest.TestCase):
    def test_same_severity_lowest_priority_wins(self):
        rules = [
            {'code': 'A', 'name': 'a', 'severity': 'Warning', 'priority': 20,
             'conditions': [{'metric': 'status_code', 'op': 'eq', 'value': '404'}]},
            {'code': 'B', 'name': 'b', 'severity': 'Warning', 'priority': 5,
             'conditions': [{'metric': 'status_code', 'op': 'gte', 'value': '400'}]},
        ]
        result = evaluate(facts(404, 10), rules)
        self.assertEqual(result['rule']['code'], 'B')
        self.assertEqual(len(result['matched']), 2)


class ConditionTest(unittest.TestCase):
    def test_operators(self):
        f = facts(404, 1500)
        self.assertTrue(check_condition(f, {'metric': 'status_code', 'op': 'in', 'value': '403, 404'}))
        self.assertTrue(check_condition(f, {'metric': 'response_time_ms', 'op': 'between', 'value': '1000,2000'}))
        self.assertFalse(check_condition(f, {'metric': 'response_time_ms', 'op': 'lt', 'value': '1500'}))
        self.assertTrue(check_condition(f, {'metric': 'error_type', 'op': 'eq', 'value': 'none'}))

    def test_missing_fact_only_matches_not_equal(self):
        f = facts(error='timeout')
        self.assertFalse(check_condition(f, {'metric': 'status_code', 'op': 'gte', 'value': '0'}))
        self.assertTrue(check_condition(f, {'metric': 'status_code', 'op': 'ne', 'value': '200'}))

    def test_invalid_value_never_matches(self):
        self.assertFalse(check_condition(facts(200, 10), {'metric': 'status_code', 'op': 'between', 'value': 'abc'}))

    def test_describe(self):
        self.assertEqual(describe_condition({'metric': 'status_code', 'op': 'between', 'value': '500,599'}),
                         'Kode HTTP antara 500–599')


if __name__ == '__main__':
    unittest.main()
