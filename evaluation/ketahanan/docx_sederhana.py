"""Pembuat file Word (.docx) sederhana: judul, paragraf, tabel, gambar. Hanya pustaka standar."""
import struct
import zipfile
from xml.sax.saxutils import escape

WARNA_STATUS = {'Lulus': 'D9F2E3', 'Gagal': 'F9D5DA', 'Batas': 'FDEFCC', 'Tinggi': 'F9D5DA', 'Sedang': 'FDEFCC', 'Rendah': 'E8ECF2'}
LEBAR_ISI = 15400  # twips, A4 lanskap dengan margin 1,27 cm


def _teks(t):
    bersih = ''.join(c for c in str(t) if c in '\t\n' or ord(c) >= 32)
    return escape(bersih)


def _run(t, tebal=False, ukuran=None, warna=None, font=None):
    pr = ('<w:b/>' if tebal else '') + (f'<w:sz w:val="{int(ukuran * 2)}"/>' if ukuran else '') + \
         (f'<w:color w:val="{warna}"/>' if warna else '') + (f'<w:rFonts w:ascii="{font}" w:hAnsi="{font}"/>' if font else '')
    return f'<w:r><w:rPr>{pr}</w:rPr><w:t xml:space="preserve">{_teks(t)}</w:t></w:r>'


class Dokumen:
    def __init__(self):
        self.isi, self.gambar = [], []

    def judul(self, teks, tingkat=1):
        self.isi.append(f'<w:p><w:pPr><w:pStyle w:val="{"Title" if tingkat == 0 else f"Heading{tingkat}"}"/></w:pPr>{_run(teks)}</w:p>')

    def paragraf(self, teks, tebal=False, ukuran=None, warna=None):
        self.isi.append(f'<w:p>{_run(teks, tebal, ukuran, warna)}</w:p>')

    def butir(self, teks):
        self.isi.append(f'<w:p><w:pPr><w:ind w:left="357" w:hanging="357"/></w:pPr>{_run("•  " + teks)}</w:p>')

    def halaman_baru(self):
        self.isi.append('<w:p><w:r><w:br w:type="page"/></w:r></w:p>')

    def tabel(self, kolom, baris, lebar=None, ukuran=8.5, keterangan=None):
        if keterangan:
            self.isi.append(f'<w:p><w:pPr><w:pStyle w:val="Caption"/><w:keepNext/></w:pPr>{_run(keterangan)}</w:p>')
        if lebar is None:
            panjang = [max([len(str(kolom[i]))] + [min(len(str(b[i])), 60) for b in baris]) + 4 for i in range(len(kolom))]
            lebar = panjang
        total = sum(lebar)
        lebar = [int(LEBAR_ISI * w / total) for w in lebar]
        sisi = ''.join(f'<w:{s} w:val="single" w:sz="4" w:color="9AA5B8"/>' for s in ('top', 'left', 'bottom', 'right', 'insideH', 'insideV'))
        xml = [f'<w:tbl><w:tblPr><w:tblW w:w="{sum(lebar)}" w:type="dxa"/><w:tblBorders>{sisi}</w:tblBorders><w:tblLayout w:type="fixed"/>'
               '<w:tblCellMar><w:left w:w="80" w:type="dxa"/><w:right w:w="80" w:type="dxa"/></w:tblCellMar></w:tblPr><w:tblGrid>',
               ''.join(f'<w:gridCol w:w="{w}"/>' for w in lebar), '</w:tblGrid>']
        for n, isi in enumerate([kolom] + list(baris)):
            kepala = n == 0
            xml.append('<w:tr>' + ('<w:trPr><w:tblHeader/><w:cantSplit/></w:trPr>' if kepala else '<w:trPr><w:cantSplit/></w:trPr>'))
            for i, nilai in enumerate(isi):
                warna = '1F2A44' if kepala else WARNA_STATUS.get(str(nilai))
                arsir = f'<w:shd w:val="clear" w:color="auto" w:fill="{warna}"/>' if warna else ''
                xml.append(f'<w:tc><w:tcPr><w:tcW w:w="{lebar[i]}" w:type="dxa"/>{arsir}</w:tcPr><w:p><w:pPr><w:pStyle w:val="Sel"/></w:pPr>'
                           f'{_run(nilai, kepala, ukuran, "FFFFFF" if kepala else None)}</w:p></w:tc>')
            xml.append('</w:tr>')
        xml.append('</w:tbl><w:p/>')
        self.isi.append(''.join(xml))

    def sisipkan_gambar(self, path, lebar_cm=22, keterangan=None):
        with open(path, 'rb') as f:
            data = f.read()
        w, h = struct.unpack('>II', data[16:24])  # ukuran PNG
        cx = int(lebar_cm * 360000)
        cy = int(cx * h / w)
        n = len(self.gambar) + 1
        self.gambar.append(data)
        self.isi.append(
            f'<w:p><w:r><w:drawing><wp:inline><wp:extent cx="{cx}" cy="{cy}"/><wp:docPr id="{n}" name="Gambar {n}"/>'
            f'<a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic>'
            f'<pic:nvPicPr><pic:cNvPr id="{n}" name="g{n}.png"/><pic:cNvPicPr/></pic:nvPicPr>'
            f'<pic:blipFill><a:blip r:embed="rIdG{n}"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>'
            f'<pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="{cx}" cy="{cy}"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr>'
            '</pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>')
        if keterangan:
            self.isi.append(f'<w:p><w:pPr><w:pStyle w:val="Caption"/></w:pPr>{_run(keterangan)}</w:p>')

    def simpan(self, path):
        ns = ('xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
              'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" '
              'xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" '
              'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
              'xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"')
        bagian = ('<w:sectPr><w:footerReference w:type="default" r:id="rIdKaki"/><w:pgSz w:w="16838" w:h="11906" w:orient="landscape"/>'
                  '<w:pgMar w:top="720" w:right="720" w:bottom="720" w:left="720" w:header="360" w:footer="360" w:gutter="0"/></w:sectPr>')
        dokumen = f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document {ns}><w:body>{"".join(self.isi)}{bagian}</w:body></w:document>'

        def gaya(id_, nama, ukuran, tebal=False, warna='1B2233', sebelum=0, sesudah=80, ekstra=''):
            return (f'<w:style w:type="paragraph" w:styleId="{id_}"><w:name w:val="{nama}"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/>'
                    f'<w:pPr><w:spacing w:before="{sebelum}" w:after="{sesudah}"/>{ekstra}</w:pPr><w:rPr>{"<w:b/>" if tebal else ""}'
                    f'<w:color w:val="{warna}"/><w:sz w:val="{ukuran * 2}"/></w:rPr></w:style>')
        styles = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                  '<w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:cs="Calibri"/><w:sz w:val="20"/><w:lang w:val="id-ID"/></w:rPr></w:rPrDefault>'
                  '<w:pPrDefault><w:pPr><w:spacing w:after="80" w:line="252" w:lineRule="auto"/></w:pPr></w:pPrDefault></w:docDefaults>'
                  '<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style>'
                  + gaya('Title', 'Title', 18, True, '1F2A44', 0, 120)
                  + gaya('Heading1', 'heading 1', 14, True, '1F2A44', 240, 120, '<w:keepNext/><w:outlineLvl w:val="0"/>')
                  + gaya('Heading2', 'heading 2', 12, True, '3B3FA6', 160, 80, '<w:keepNext/><w:outlineLvl w:val="1"/>')
                  + gaya('Caption', 'caption', 10, True, '1F2A44', 80, 60)
                  + gaya('Sel', 'Isi Tabel', 9, False, '1B2233', 20, 20)
                  + '</w:styles>')
        kaki = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:ftr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                '<w:p><w:pPr><w:jc w:val="right"/></w:pPr><w:r><w:t xml:space="preserve">Halaman </w:t></w:r>'
                '<w:fldSimple w:instr=" PAGE "><w:r><w:t>1</w:t></w:r></w:fldSimple></w:p></w:ftr>')
        rel = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships'
        hubungan = [f'<Relationship Id="rIdGaya" Type="{rel}/styles" Target="styles.xml"/>',
                    f'<Relationship Id="rIdKaki" Type="{rel}/footer" Target="footer1.xml"/>']
        hubungan += [f'<Relationship Id="rIdG{i}" Type="{rel}/image" Target="media/g{i}.png"/>' for i in range(1, len(self.gambar) + 1)]
        w = 'application/vnd.openxmlformats-officedocument.wordprocessingml'
        tipe = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                '<Default Extension="xml" ContentType="application/xml"/><Default Extension="png" ContentType="image/png"/>'
                f'<Override PartName="/word/document.xml" ContentType="{w}.document.main+xml"/>'
                f'<Override PartName="/word/styles.xml" ContentType="{w}.styles+xml"/>'
                f'<Override PartName="/word/footer1.xml" ContentType="{w}.footer+xml"/></Types>')
        akar = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                f'<Relationship Id="rId1" Type="{rel}/officeDocument" Target="word/document.xml"/></Relationships>')
        with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as z:
            z.writestr('[Content_Types].xml', tipe)
            z.writestr('_rels/.rels', akar)
            z.writestr('word/document.xml', dokumen)
            z.writestr('word/styles.xml', styles)
            z.writestr('word/footer1.xml', kaki)
            z.writestr('word/_rels/document.xml.rels', '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                       f'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">{"".join(hubungan)}</Relationships>')
            for i, data in enumerate(self.gambar, 1):
                z.writestr(f'word/media/g{i}.png', data)
