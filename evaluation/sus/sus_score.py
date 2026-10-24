"""Hitung skor System Usability Scale (SUS) dari CSV jawaban responden.

Format CSV: responden,q1,q2,...,q10  (nilai 1-5)
    python evaluation/sus/sus_score.py evaluation/sus/jawaban_sus.csv
"""
import csv
import statistics
import sys


def sus_score(answers):
    """answers: 10 nilai 1-5. Return skor 0-100."""
    if len(answers) != 10 or any(a not in (1, 2, 3, 4, 5) for a in answers):
        raise ValueError('Butuh 10 jawaban bernilai 1-5')
    total = sum((a - 1) if i % 2 == 0 else (5 - a) for i, a in enumerate(answers))
    return total * 2.5


def grade(score):
    """Skala nilai Sauro & Lewis (2016) dan tingkat penerimaan Bangor dkk. (2008)."""
    letter = 'A' if score >= 80.3 else 'B' if score >= 74 else 'C' if score >= 68 else 'D' if score >= 51 else 'F'
    accept = 'Acceptable' if score >= 70 else 'Marginal' if score >= 50 else 'Not acceptable'
    return letter, accept


def main(path):
    with open(path, encoding='utf-8-sig') as f:
        rows = list(csv.DictReader(f))
    scores = []
    print(f"{'Responden':<20} {'Skor':>6}")
    for row in rows:
        score = sus_score([int(row[f'q{i}']) for i in range(1, 11)])
        scores.append(score)
        print(f"{row['responden']:<20} {score:>6.1f}")
    if not scores:
        sys.exit('Belum ada jawaban.')
    mean = statistics.mean(scores)
    letter, accept = grade(mean)
    print(f"\nJumlah responden : {len(scores)}")
    print(f"Rata-rata SUS    : {mean:.1f}")
    if len(scores) > 1:
        print(f"Simpangan baku   : {statistics.stdev(scores):.1f}")
    print(f"Grade            : {letter} ({accept})")


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else 'evaluation/sus/jawaban_sus.csv')
