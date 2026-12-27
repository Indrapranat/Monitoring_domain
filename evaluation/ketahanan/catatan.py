"""Penampung hasil pengujian: baris rekapitulasi, tabel tambahan, dan temuan."""
import json
from datetime import datetime

LULUS = 'Lulus'    # perilaku sesuai harapan
GAGAL = 'Gagal'    # bug atau serangan lolos yang seharusnya tertangani
BATAS = 'Batas'    # batas yang berasal dari rancangan (ambang aturan / data yang tersedia)


class Rekap:
    def __init__(self):
        self.baris = []   # dict: id, kelompok, skenario, masukan, harapan, aktual, status
        self.tabel = {}   # nama -> {'kolom': [...], 'baris': [...]}
        self.info = {}
        self.berkas_progres = None  # file JSON per baris, dibaca halaman Pengujian

    def catat(self, id_, kelompok, skenario, masukan, harapan, aktual, status):
        self.baris.append(dict(id=id_, kelompok=kelompok, skenario=skenario, masukan=masukan,
                               harapan=harapan, aktual=aktual, status=status))
        if self.berkas_progres:
            with open(self.berkas_progres, 'a', encoding='utf-8') as f:
                print(json.dumps(self.baris[-1], ensure_ascii=False), file=f)
        print(f"[{datetime.now():%H:%M:%S}] {status:5s} {id_:8s} {skenario} -> {aktual}", flush=True)

    def buat_tabel(self, nama, kolom):
        self.tabel[nama] = {'kolom': kolom, 'baris': []}
        return self.tabel[nama]['baris']

    def status(self, id_):
        return [b['status'] for b in self.baris if b['id'] == id_]
