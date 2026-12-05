"""5GDAD Algorithm 2 (network traffic preprocessing) applied to UPF telemetry reports.

Reports are grouped per (time window tau, flow id); each group keeps at most n per-packet feature rows.
Samples are min-max normalised with fixed per-feature ranges (so training and online detection use the same
scale), zero-padded to n rows and labelled with the flow-level label L[id].
"""
import numpy as np

from .report import FEATURES

# per-feature max for min-max scaling (min = 0); counters are log-scaled first
_MAX = {'src_ip_hi': 65535, 'src_ip_lo': 65535, 'dst_ip_hi': 65535, 'dst_ip_lo': 65535, 'sport': 65535,
        'dport': 65535, 'proto': 255, 'ttl': 255, 'total_len': 1600, 'tcp_flags': 255, 'tcp_window': 65535,
        'flow_pkts': 32.0, 'sess_pkts': 32.0, 'iat_us': 21.0, 'dir_dl': 1, 'verdict': 255}
_LOG = {'flow_pkts', 'sess_pkts', 'iat_us'}
F = len(FEATURES)


def normalise_row(row):
    out = np.zeros(F, dtype=np.float32)
    for j, name in enumerate(FEATURES):
        v = float(row[j])
        if name in _LOG:
            v = np.log2(1.0 + max(v, 0.0))
        out[j] = min(max(v / _MAX[name], 0.0), 1.0)
    return out


def preprocess(packets, labels, t, n):
    """packets: iterable of (ts_seconds, flow_id, feature_row); labels: dict flow_id -> 0/1 (from the traffic
    generator manifest, never from a detector). Returns X [N, n, F] float32, y [N] int, keys [(tau, id)]."""
    E = {}
    tau = -1.0
    for ts, fid, row in packets:
        if tau < 0 or ts - tau > t:
            tau = ts
        lst = E.setdefault((tau, fid), [])
        if len(lst) < n:
            lst.append(normalise_row(row))
    X = np.zeros((len(E), n, F), dtype=np.float32)
    y = np.zeros(len(E), dtype=np.int64)
    keys = list(E.keys())
    for k, key in enumerate(keys):
        rows = E[key]
        X[k, :len(rows)] = np.stack(rows)
        y[k] = int(labels.get(key[1], 0))
    return X, y, keys
