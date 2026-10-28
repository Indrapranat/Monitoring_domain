"""Logo (favicon) resmi setiap domain, diambil langsung dari situsnya dan disimpan di cache lokal.

Urutan pencarian: <link rel="apple-touch-icon"> (resolusi tinggi) -> <link rel="icon"> dengan
ukuran terbesar -> /favicon.ico. Tidak memakai layanan pihak ketiga (mis. Google), sehingga
daftar domain tidak dikirim ke luar dan logo tetap tampil saat offline setelah tersimpan.

Modul ini tidak bergantung pada Flask/database agar mudah diuji.
"""
import json
import os
import re
import time
from urllib.parse import urljoin

import requests

CACHE_DIR = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'instance', 'logos'))
TIMEOUT = 6
MAX_BYTES = 512 * 1024
RETRY_MISSING_AFTER = 24 * 3600  # situs tanpa logo dicoba lagi setelah 24 jam
HEADERS = {'User-Agent': 'Mozilla/5.0 (MonitoringDomain logo fetcher)'}

LINK_TAG = re.compile(r'<link\b[^>]*>', re.IGNORECASE)
ATTR = re.compile(r'([a-zA-Z-]+)\s*=\s*("([^"]*)"|\'([^\']*)\'|([^\s>]+))')


def _attrs(tag):
    return {m.group(1).lower(): (m.group(3) or m.group(4) or m.group(5) or '') for m in ATTR.finditer(tag)}


def icon_candidates(html, base_url):
    """URL ikon dari HTML, urut dari yang paling baik."""
    scored = []
    for tag in LINK_TAG.findall(html[:200_000]):
        attrs = _attrs(tag)
        rel = attrs.get('rel', '').lower().split()
        href = attrs.get('href')
        if not href or not ('icon' in rel or 'apple-touch-icon' in rel or 'apple-touch-icon-precomposed' in rel):
            continue
        size = max((int(n) for n in re.findall(r'(\d+)x\d+', attrs.get('sizes', ''))), default=0)
        if 'apple-touch-icon' in rel or 'apple-touch-icon-precomposed' in rel:
            score = 1000 + (size or 180)
        elif href.lower().endswith('.svg') or attrs.get('type', '') == 'image/svg+xml':
            score = 900
        else:
            score = size or 16
        scored.append((score, urljoin(base_url, href)))
    ordered = [url for _, url in sorted(scored, key=lambda s: -s[0])]
    ordered.append(urljoin(base_url, '/favicon.ico'))
    return list(dict.fromkeys(ordered))  # buang duplikat, urutan tetap


def sniff_image(data):
    """Content-Type yang aman bila data benar-benar gambar, selain itu None."""
    if data.startswith(b'\x89PNG'):
        return 'image/png'
    if data.startswith(b'\xff\xd8'):
        return 'image/jpeg'
    if data.startswith((b'GIF87a', b'GIF89a')):
        return 'image/gif'
    if data[:4] == b'RIFF' and data[8:12] == b'WEBP':
        return 'image/webp'
    if data.startswith(b'\x00\x00\x01\x00'):
        return 'image/x-icon'
    if b'<svg' in data[:4096].lower():  # SVG dikenali dari isinya, bukan dari header server
        return 'image/svg+xml'
    return None


def fetch_logo(site_url):
    """Return (bytes, content_type, sumber) logo situs, atau None bila tidak ada."""
    session = requests.Session()
    session.headers.update(HEADERS)
    try:
        page = session.get(site_url, timeout=TIMEOUT, allow_redirects=True)
        base, html = page.url, page.text if 'html' in page.headers.get('Content-Type', '') else ''
    except requests.RequestException:
        base, html = site_url, ''
    for candidate in icon_candidates(html, base):
        try:
            resp = session.get(candidate, timeout=TIMEOUT, stream=True)
            if resp.status_code != 200:
                continue
            data = resp.raw.read(MAX_BYTES + 1, decode_content=True)
            if not data or len(data) > MAX_BYTES:
                continue
            content_type = sniff_image(data)
            if content_type:
                return data, content_type, candidate
        except requests.RequestException:
            continue
    return None


def _paths(domain_id):
    return os.path.join(CACHE_DIR, f'{domain_id}.img'), os.path.join(CACHE_DIR, f'{domain_id}.json')


def cached_logo(domain_id):
    """('ok', bytes, type) | ('missing', None, None) | (None, None, None) bila belum pernah/kedaluwarsa."""
    image_path, meta_path = _paths(domain_id)
    try:
        with open(meta_path, encoding='utf-8') as f:
            meta = json.load(f)
    except (OSError, ValueError):
        return None, None, None
    if meta.get('missing'):
        if time.time() - meta.get('fetched_at', 0) > RETRY_MISSING_AFTER:
            return None, None, None
        return 'missing', None, None
    try:
        with open(image_path, 'rb') as f:
            return 'ok', f.read(), meta['content_type']
    except OSError:
        return None, None, None


def refresh_logo(domain_id, site_url):
    """Ambil logo dari situs dan simpan ke cache. Return True bila logo ditemukan."""
    os.makedirs(CACHE_DIR, exist_ok=True)
    image_path, meta_path = _paths(domain_id)
    result = fetch_logo(site_url)
    meta = {'fetched_at': time.time(), 'site': site_url}
    if result:
        data, content_type, source = result
        with open(image_path, 'wb') as f:
            f.write(data)
        meta.update(content_type=content_type, source=source)
    else:
        meta['missing'] = True
    with open(meta_path, 'w', encoding='utf-8') as f:
        json.dump(meta, f)
    return bool(result)


def forget_logo(domain_id):
    for path in _paths(domain_id):
        try:
            os.remove(path)
        except OSError:
            pass
