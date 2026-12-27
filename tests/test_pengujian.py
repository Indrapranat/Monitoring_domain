"""Menu Pengujian: akses terbatas, hanya jenis dari daftar, satu pengujian sekaligus, baca hasil.

Proses pengujian diganti tiruan; skrip uji sungguhan tidak dijalankan di sini.
"""
import json
import os
import tempfile
import unittest
from unittest import mock

from test_app import AppTestCase, monitoring

pengujian = monitoring.pengujian


def tulis_hasil(folder, nama, status):
    os.makedirs(os.path.join(folder, nama))
    data = {'info': {'durasi_menit': 1.0, 'mode': 'penuh'},
            'baris': [{'id': 'B-01', 'kelompok': 'B', 'skenario': '<script>alert(1)</script>', 'masukan': 'x',
                       'harapan': 'y', 'aktual': 'z', 'status': status}],
            'tabel': {}, 'bug': [['Tinggi', 'contoh temuan', 'B-01', 'saran', 'Belum diperbaiki']] if status == 'Gagal' else []}
    with open(os.path.join(folder, nama, 'data.json'), 'w', encoding='utf-8') as f:
        json.dump(data, f)
    with open(os.path.join(folder, nama, 'rekapitulasi.csv'), 'w', encoding='utf-8') as f:
        f.write('id\nB-01\n')


class PengujianTestCase(AppTestCase):
    LAMA, BARU = 'ketahanan_20260101_100000', 'ketahanan_20260102_100000'

    def setUp(self):
        super().setUp()
        folder = tempfile.mkdtemp(prefix='uji-menu-')
        for nama, nilai in (('HASIL', os.path.join(folder, 'hasil')), ('INSTANCE', folder),
                            ('BERKAS_STATUS', os.path.join(folder, 'status.json')),
                            ('BERKAS_LOG', os.path.join(folder, 'log.txt')), ('_proses', None)):
            p = mock.patch.object(pengujian, nama, nilai)
            p.start()
            self.addCleanup(p.stop)
        tulis_hasil(pengujian.HASIL, self.LAMA, 'Gagal')
        tulis_hasil(pengujian.HASIL, self.BARU, 'Lulus')
        for target, kw in ((('kendala'), dict(return_value=None)),):
            p = mock.patch.object(pengujian, target, **kw)
            p.start()
            self.addCleanup(p.stop)
        self.proses = mock.Mock(pid=4321)
        self.proses.poll.return_value = None
        p = mock.patch.object(pengujian.subprocess, 'Popen', return_value=self.proses)
        self.popen = p.start()
        self.addCleanup(p.stop)

    def masuk(self):
        with self.client.session_transaction() as s:
            s['username'] = 'admin'

    def test_wajib_login_dan_hanya_komputer_lokal(self):
        self.assertEqual(self.client.get('/testing').status_code, 302)
        self.masuk()
        jauh = {'REMOTE_ADDR': '192.168.1.20'}
        self.assertEqual(self.client.get('/testing', environ_base=jauh).status_code, 403)
        self.assertEqual(self.client.post('/testing/start', data={'jenis': 'bug'}, environ_base=jauh).status_code, 403)
        self.popen.assert_not_called()

    def test_halaman_menampilkan_hasil_terbaru_tanpa_menjalankan_html(self):
        self.masuk()
        html = self.client.get(f'/testing?lihat={self.LAMA}').get_data(as_text=True)
        self.assertIn('contoh temuan', html)
        self.assertNotIn('<script>alert(1)</script>', html)

    def test_jenis_tidak_dikenal_ditolak(self):
        self.masuk()
        self.client.post('/testing/start', data={'jenis': '--bagian'})
        self.popen.assert_not_called()

    def test_hanya_satu_pengujian_sekaligus(self):
        self.masuk()
        self.client.post('/testing/start', data={'jenis': 'beban', 'cepat': '1'})
        self.client.post('/testing/start', data={'jenis': 'bug'})
        self.assertEqual(self.popen.call_count, 1)
        perintah = self.popen.call_args[0][0]
        self.assertEqual(perintah[-3:], ['--bagian', 'A', '--cepat'])
        self.assertNotIn('WERKZEUG_SERVER_FD', self.popen.call_args[1]['env'])
        keadaan = self.client.get('/api/testing/status').get_json()
        self.assertTrue(keadaan['berjalan'])
        self.assertEqual(keadaan['perkiraan'], pengujian.PERKIRAAN_A_CEPAT)

    def test_proses_berhenti_tanpa_hasil_dilaporkan_gagal(self):
        self.assertIsNone(pengujian.mulai('serangan'))
        self.proses.poll.return_value = 1
        keadaan = pengujian.keadaan()
        self.assertFalse(keadaan['berjalan'])
        self.assertTrue(keadaan['gagal_jalan'])

    def test_unduhan_hanya_berkas_yang_diizinkan(self):
        self.masuk()
        r = self.client.get(f'/testing/{self.BARU}/csv')
        self.assertEqual(r.status_code, 200)
        r.close()
        for path in (f'/testing/{self.BARU}/data.json', '/testing/..%2F..%2Fapp/csv', '/testing/ketahanan_x/csv'):
            self.assertEqual(self.client.get(path).status_code, 404, path)
        self.assertIsNone(pengujian.muat('../' + self.BARU))

    def test_perbandingan_sebelum_sesudah(self):
        banding = pengujian.bandingkan(pengujian.muat(self.LAMA), pengujian.muat(self.BARU))
        self.assertEqual((banding['diperbaiki'], banding['memburuk'], len(banding['berubah'])), (1, 0, 1))
        self.assertEqual([h['nama'] for h in pengujian.riwayat()], [self.BARU, self.LAMA])


if __name__ == '__main__':
    unittest.main()
