"""Train the 5GDAD CNN on UPF telemetry.

Input CSV (written by collector.py --csv): ts_s, flow_id, teid, src, <FEATURES...>
Labels come from the traffic generator manifest (traffic/gtpu_attacks.py writes attackers.json: attacker inner
sources and TEIDs); a flow is malicious if its source or TEID is listed. Detector verdicts are never used as labels.

python -m upf5gdad.train --csv reports.csv --attackers attackers.json --out model.pt [--n 16 --t 1.0 --epochs 9]
"""
import argparse
import csv
import json

import numpy as np
import torch
from torch import nn

from .model import CNN5GDAD
from .preprocess import F, preprocess
from .report import FEATURES


def load(csv_path, attackers):
    bad_src = set(attackers.get('inner_src', [])) | set(attackers.get('n6_src', [])); bad_teid = set(attackers.get('teid', []))
    pkts, labels = [], {}
    with open(csv_path) as fh:
        for r in csv.DictReader(fh):
            fid = r['flow_id']
            row = [float(r[k]) for k in FEATURES]
            pkts.append((float(r['ts_s']), fid, row))
            labels[fid] = int(r['src'] in bad_src or int(r['teid']) in bad_teid)
    pkts.sort(key=lambda p: p[0])
    return pkts, labels


def metrics(y, p):
    tp = int(((p == 1) & (y == 1)).sum()); tn = int(((p == 0) & (y == 0)).sum())
    fp = int(((p == 1) & (y == 0)).sum()); fn = int(((p == 0) & (y == 1)).sum())
    acc = (tp + tn) / max(len(y), 1); prec = tp / max(tp + fp, 1); rec = tp / max(tp + fn, 1)
    f1 = 2 * prec * rec / max(prec + rec, 1e-9)
    return {'n': int(len(y)), 'tp': tp, 'tn': tn, 'fp': fp, 'fn': fn, 'accuracy': acc, 'precision': prec,
            'recall': rec, 'f1': f1, 'fpr': fp / max(fp + tn, 1), 'fnr': fn / max(fn + tp, 1)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--csv', required=True); ap.add_argument('--attackers', required=True)
    ap.add_argument('--out', required=True); ap.add_argument('--n', type=int, default=16)
    ap.add_argument('--t', type=float, default=1.0); ap.add_argument('--epochs', type=int, default=9)
    ap.add_argument('--lr', type=float, default=1e-3); ap.add_argument('--batch', type=int, default=256)
    ap.add_argument('--seed', type=int, default=0)
    a = ap.parse_args()
    torch.manual_seed(a.seed); rng = np.random.default_rng(a.seed)
    pkts, labels = load(a.csv, json.load(open(a.attackers)))
    X, y, _ = preprocess(pkts, labels, a.t, a.n)
    if len(y) < 20 or len(set(int(v) for v in y)) < 2:
        raise SystemExit(f'not enough training samples: {len(y)} samples, classes {sorted(set(int(v) for v in y))} '
                         f'(reports received: {len(pkts)}); check that reports reach the collector')
    idx = rng.permutation(len(y)); n_tr = int(.7 * len(y)); n_va = int(.15 * len(y))
    tr, va, te = idx[:n_tr], idx[n_tr:n_tr + n_va], idx[n_tr + n_va:]
    Xt, yt = torch.tensor(X), torch.tensor(y, dtype=torch.float32)
    m = CNN5GDAD(a.n, F); opt = torch.optim.Adam(m.parameters(), lr=a.lr); lossf = nn.BCEWithLogitsLoss()
    for ep in range(a.epochs):
        m.train(); perm = tr[rng.permutation(len(tr))]
        for i in range(0, len(perm), a.batch):
            b = perm[i:i + a.batch]
            opt.zero_grad(); loss = lossf(m(Xt[b]), yt[b]); loss.backward(); opt.step()
        m.eval(); pv = (m.predict_proba(Xt[va]) >= .5).int().numpy()
        print(f'epoch {ep + 1} loss {loss.item():.4f} val {metrics(y[va], pv)}')
    pt = (m.predict_proba(Xt[te]) >= .5).int().numpy()
    res = {'test': metrics(y[te], pt), 'samples': int(len(y)), 'malicious': int(y.sum()), 'n': a.n, 't': a.t,
           'epochs': a.epochs, 'seed': a.seed, 'csv': a.csv}
    torch.save({'state_dict': m.state_dict(), 'n': a.n, 'f': F}, a.out)
    json.dump(res, open(a.out + '.metrics.json', 'w'), indent=1)
    print(json.dumps(res['test']))


if __name__ == '__main__':
    main()
