"""Offline tests: report encode/parse (incl. GTP-U + PSC decapsulation), Algorithm 2 preprocessing, CNN shapes,
and a smoke training run on synthetic reports. Run: python -m pytest tests (torch needed for the model tests)."""
import json
import os
import subprocess
import sys

import numpy as np
from scapy.all import IP, TCP, UDP, Ether, Raw
from scapy.contrib.gtp import GTP_U_Header, GTPPDUSessionContainer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from upf5gdad.report import FEATURES, REPORT_LEN, build_report, feature_row, flow_key, parse_report  # noqa: E402
from upf5gdad.preprocess import F, preprocess  # noqa: E402


def _gtp_pkt():
    inner = IP(src='10.45.0.2', dst='203.0.113.10', ttl=63) / TCP(sport=40000, dport=443, flags='S', window=1234) / Raw(b'x' * 10)
    return bytes(Ether() / IP(src='198.51.100.11', dst='198.51.100.1') / UDP(sport=2152, dport=2152) /
                 GTP_U_Header(teid=4097, gtp_type=255, E=1, next_ex=0x85) / GTPPDUSessionContainer(type=1, QFI=9) / inner)


def test_report_roundtrip_gtpu():
    raw = _gtp_pkt()[:128]
    b = build_report(verdict=5, dir_dl=0, dropped=1, qfi=9, session_id=1, teid=4097, peer_ip='198.51.100.11',
                     ts_ns=123, flow_pkts=7, sess_pkts=9, ingress_port=1, raw=raw)
    r = parse_report(b)
    assert REPORT_LEN == 28 and r.verdict == 5 and r.dropped == 1 and r.teid == 4097 and r.peer_ip == '198.51.100.11'
    assert r.inner['proto'] == 6 and r.inner['sport'] == 40000 and r.inner['dport'] == 443
    assert r.inner['tcp_flags'] == 0x02 and r.inner['tcp_window'] == 1234 and r.inner['ttl'] == 63
    assert flow_key(r)[0] == int.from_bytes(bytes([10, 45, 0, 2]), 'big')
    assert len(feature_row(r, 5)) == len(FEATURES)


def test_report_plain_n6():
    raw = bytes(Ether() / IP(src='198.51.100.66', dst='10.45.0.2') / UDP(sport=1, dport=5001))
    r = parse_report(build_report(dir_dl=1, raw=raw))
    assert r.dir_dl == 1 and r.inner['dport'] == 5001


def test_preprocess_windows_and_padding():
    rows = [(0.0, 'a', [1] * F), (0.1, 'a', [2] * F), (0.2, 'b', [3] * F), (1.5, 'a', [4] * F)]
    X, y, keys = preprocess(rows, {'b': 1}, t=1.0, n=4)
    assert X.shape == (3, 4, F) and list(y) == [0, 1, 0]
    assert np.count_nonzero(X[0].sum(1)) == 2 and np.count_nonzero(X[2].sum(1)) == 1


def test_cnn_shapes():
    import torch
    from upf5gdad.model import CNN5GDAD
    m = CNN5GDAD(16, F)
    out = m(torch.zeros(5, 16, F))
    assert out.shape == (5,)
    assert sum(p.numel() for p in m.parameters()) > 0


def test_train_smoke(tmp_path):
    """Synthetic reports: attack flows (high flow/session counts, tiny packets) vs benign. Checks the pipeline runs end to
    end and writes metrics; the numbers are NOT an evaluation of the method."""
    import csv
    rng = np.random.default_rng(0)
    p = tmp_path / 'r.csv'
    with open(p, 'w', newline='') as fh:
        w = csv.writer(fh); w.writerow(['ts_s', 'flow_id', 'teid', 'src', 'session_id', 'dropped', 'lut_hit'] + FEATURES)
        for i in range(4000):
            bad = i % 2
            src = '10.45.0.9' if bad else f'10.45.0.{2 + i % 50}'
            row = [10, 45, 0, 0, int(rng.integers(1024, 65535)), 80 if bad else 443, 17 if bad else 6, 64,
                   46 if bad else int(rng.integers(60, 1400)), 0 if bad else 16, 0 if bad else 500,
                   int(rng.integers(500, 5000)) if bad else int(rng.integers(1, 20)),
                   int(rng.integers(500, 5000)) if bad else int(rng.integers(1, 50)), 1 if bad else int(rng.integers(1000, 90000)), 0, 0]
            w.writerow([i * 0.001, f'f{i % 400}', 4097 if bad else 4100, src, 1, 0, 0] + row)
    att = tmp_path / 'a.json'; json.dump({'inner_src': ['10.45.0.9'], 'teid': [4097]}, open(att, 'w'))
    out = tmp_path / 'm.pt'
    subprocess.run([sys.executable, '-m', 'upf5gdad.train', '--csv', str(p), '--attackers', str(att), '--out', str(out),
                    '--epochs', '2', '--t', '0.5'], check=True, cwd=os.path.join(os.path.dirname(__file__), '..'))
    res = json.load(open(str(out) + '.metrics.json'))
    assert res['samples'] > 0 and 0 <= res['test']['f1'] <= 1
