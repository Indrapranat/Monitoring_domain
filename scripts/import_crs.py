"""Ubah rule SQL injection resmi OWASP CRS (REQUEST-942) menjadi data JSON untuk aplikasi.

    env\\Scripts\\python.exe scripts\\import_crs.py app\\data\\crs\\REQUEST-942-APPLICATION-ATTACK-SQLI.conf

Sumber: https://github.com/coreruleset/coreruleset (Apache License 2.0). File .conf asli
disimpan apa adanya di app/data/crs/ untuk penelusuran; hasil konversi di
app/data/crs/crs_942_sqli.json. Rule tidak diubah: pola regex, target, transformasi,
dan rantai (chain) diambil persis dari file resmi.
"""
import json
import os
import re
import sys

SECRULE = re.compile(r'SecRule\s+(\S+)\s+"((?:[^"\\]|\\.)*)"(?:\s+"((?:[^"\\]|\\.)*)")?', re.S)
VERSION = re.compile(r"ver:'OWASP_CRS/([0-9.]+)'")


def split_actions(text):
    """Pisahkan daftar action ModSecurity berdasarkan koma di luar tanda kutip tunggal."""
    parts, current, quoted = [], [], False
    for ch in text:
        if ch == "'":
            quoted = not quoted
        if ch == ',' and not quoted:
            parts.append(''.join(current).strip())
            current = []
        else:
            current.append(ch)
    if current:
        parts.append(''.join(current).strip())
    return [p for p in parts if p]


def pcre_to_python(pattern):
    """Terjemahkan sintaks khusus PCRE yang tidak dikenal modul re Python, tanpa mengubah makna.

    \\x{hh} -> \\xhh (byte heksadesimal), \\z -> \\Z (akhir string mutlak).
    Return (pola_python, daftar_perubahan).
    """
    changes = []
    translated = re.sub(r'\\x\{([0-9a-fA-F]{2})\}', lambda m: '\\x' + m.group(1), pattern)
    if translated != pattern:
        changes.append('\\x{hh} -> \\xhh')
    before = translated
    translated = re.sub(r'(?<!\\)((?:\\\\)*)\\z', r'\1\\Z', translated)
    if translated != before:
        changes.append('\\z -> \\Z')
    return translated, changes


def parse_operator(text):
    text = text.replace('\\"', '"')
    negate = text.startswith('!')
    if negate:
        text = text[1:]
    name, _, arg = text.partition(' ')
    op = {'operator': name, 'argument': arg, 'negate': negate}
    if name == '@rx':
        python_pattern, changes = pcre_to_python(arg)
        if changes:
            op['python_pattern'] = python_pattern
            op['translated'] = changes
    return op


def parse(conf_text):
    joined = re.sub(r'\\\r?\n\s*', ' ', conf_text)  # gabungkan baris lanjutan "\"
    rules, pending_parent = [], None
    for match in SECRULE.finditer(joined):
        targets, operator_text, actions_text = match.group(1), match.group(2), match.group(3) or ''
        actions = split_actions(actions_text)
        op = parse_operator(operator_text)

        if pending_parent is not None:  # bagian kedua dari rule berantai
            pending_parent['chain'].append({'subject': targets, **op})
            if 'chain' not in actions:
                pending_parent = None
            continue

        action_map = {}
        for a in actions:
            key, _, value = a.partition(':')
            action_map.setdefault(key, []).append(value.strip("'"))
        rule_id = action_map.get('id', [''])[0]
        if not rule_id.startswith('942') or targets == 'TX:DETECTION_PARANOIA_LEVEL':
            continue  # penanda paranoia level / bukan rule deteksi

        tags = action_map.get('tag', [])
        level = next((int(t.split('/')[1]) for t in tags if t.startswith('paranoia-level/')), 1)
        rule = {
            'id': int(rule_id),
            'paranoia_level': level,
            'msg': action_map.get('msg', [''])[0],
            'severity': action_map.get('severity', [''])[0],
            'targets': targets.split('|'),
            **op,
            'transforms': [t for t in action_map.get('t', []) if t != 'none'],
            'chain': [],
        }
        if op['operator'] == '@detectSQLi':
            rule['unsupported'] = 'Butuh libinjection (pustaka C) yang tidak tersedia siap pakai untuk Windows'
        rules.append(rule)
        if 'chain' in actions:
            pending_parent = rule
    return rules


def main(conf_path):
    with open(conf_path, encoding='utf-8') as f:
        text = f.read()
    version = VERSION.search(text).group(1)
    rules = parse(text)
    out_path = os.path.join(os.path.dirname(conf_path), 'crs_942_sqli.json')
    data = {
        'source': 'OWASP CRS ' + version + ' - ' + os.path.basename(conf_path),
        'url': 'https://github.com/coreruleset/coreruleset/blob/v' + version + '/rules/' + os.path.basename(conf_path),
        'license': 'Apache License 2.0 (lihat LICENSE di folder ini)',
        'version': version,
        'rules': rules,
    }
    with open(out_path, 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False, indent=1)

    by_level = {}
    for r in rules:
        by_level[r['paranoia_level']] = by_level.get(r['paranoia_level'], 0) + 1
    print(f"CRS {version}: {len(rules)} rule ({', '.join(f'PL{k}={v}' for k, v in sorted(by_level.items()))}), "
          f"{sum(1 for r in rules if r['chain'])} berantai, "
          f"{sum(1 for r in rules if r.get('unsupported'))} tidak didukung -> {out_path}")


if __name__ == '__main__':
    main(sys.argv[1])
