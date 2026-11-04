"""Test logo domain (favicon dari situsnya) dan tema gelap.

Jalankan dari root project:  env\\Scripts\\python.exe -m unittest discover -s tests -v
"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'app'))

import logos  # noqa: E402
from test_app import AppTestCase  # noqa: E402

import app as monitoring  # noqa: E402

PNG = b'\x89PNG\r\n\x1a\n' + b'\x00' * 32


class IconDiscoveryTest(unittest.TestCase):
    def test_best_icon_first_and_favicon_last(self):
        html = '''<head>
          <link rel="icon" href="/favicon-16.png" sizes="16x16">
          <link rel="icon" type="image/png" href="img/icon-192.png" sizes="192x192">
          <link rel="apple-touch-icon" href="https://cdn.contoh.test/apple.png">
          <link rel="stylesheet" href="/style.css">
        </head>'''
        self.assertEqual(logos.icon_candidates(html, 'https://contoh.test/berita/'), [
            'https://cdn.contoh.test/apple.png',
            'https://contoh.test/berita/img/icon-192.png',
            'https://contoh.test/favicon-16.png',
            'https://contoh.test/favicon.ico',
        ])

    def test_no_html_still_tries_favicon(self):
        self.assertEqual(logos.icon_candidates('', 'http://contoh.test'), ['http://contoh.test/favicon.ico'])

    def test_sniff_real_images_only(self):
        self.assertEqual(logos.sniff_image(PNG), 'image/png')
        self.assertEqual(logos.sniff_image(b'\x00\x00\x01\x00' + b'\x00' * 20), 'image/x-icon')
        self.assertEqual(logos.sniff_image(b'<?xml version="1.0"?><svg xmlns="..."></svg>'), 'image/svg+xml')
        self.assertIsNone(logos.sniff_image(b'<!doctype html><html>404</html>'))  # halaman error, bukan gambar


class LogoRouteTest(AppTestCase):
    def setUp(self):
        super().setUp()
        self.domain = self.add_domain()
        logos.forget_logo(self.domain.id)
        self.login()

    def test_logo_fetched_once_then_served_from_cache(self):
        with mock.patch.object(logos, 'fetch_logo', return_value=(PNG, 'image/png', 'http://contoh.test/a.png')) as fetch:
            first = self.client.get(f'/domains/{self.domain.id}/logo')
            second = self.client.get(f'/domains/{self.domain.id}/logo')
        self.assertEqual((first.status_code, first.mimetype, first.data), (200, 'image/png', PNG))
        self.assertIn('sandbox', first.headers['Content-Security-Policy'])  # SVG dari luar tidak bisa menjalankan script
        self.assertEqual(first.headers['X-Content-Type-Options'], 'nosniff')
        self.assertEqual(second.status_code, 200)
        self.assertEqual(fetch.call_count, 1)

    def test_site_without_logo_returns_404_and_is_not_refetched(self):
        with mock.patch.object(logos, 'fetch_logo', return_value=None) as fetch:
            self.assertEqual(self.client.get(f'/domains/{self.domain.id}/logo').status_code, 404)
            self.assertEqual(self.client.get(f'/domains/{self.domain.id}/logo').status_code, 404)
        self.assertEqual(fetch.call_count, 1)

    def test_deleting_domain_removes_cached_logo(self):
        with mock.patch.object(logos, 'fetch_logo', return_value=(PNG, 'image/png', 'x')):
            self.client.get(f'/domains/{self.domain.id}/logo')
        self.assertEqual(logos.cached_logo(self.domain.id)[0], 'ok')
        self.client.delete(f'/delete-domain/{self.domain.id}')
        self.assertIsNone(logos.cached_logo(self.domain.id)[0])

    def test_pages_show_logo_and_theme_switcher(self):
        for url in ['/dashboard', '/incidents', '/reports', f'/domain-history/{self.domain.id}', '/live']:
            with self.subTest(url):
                html = self.client.get(url).get_data(as_text=True)
                self.assertIn('css/admin.css', html)
                self.assertIn('data-theme="dark"', html)
                self.assertIn("localStorage.getItem('theme')", html)  # tema dipasang sebelum halaman digambar
        dashboard = self.client.get('/dashboard').get_data(as_text=True)
        self.assertIn(f'/domains/{self.domain.id}/logo', dashboard)
        live = self.client.get('/api/live').get_json()
        self.assertEqual(live['domains'][0]['logo_url'], f'/domains/{self.domain.id}/logo')

    def test_admin_css_is_served(self):
        resp = self.client.get('/static/css/admin.css')
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b'[data-bs-theme="dark"]', resp.data)
        resp.close()


if __name__ == '__main__':
    unittest.main()
