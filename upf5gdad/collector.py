"""5GDAD-UPF collector + online detector (runs on the BlueField-2 DPU Arm cores or a server).

Receives switch reports on UDP/32766, writes per-packet features (CSV), and optionally runs the CNN every window
(Algorithm 1): every flow of the window is classified; a source (inner source + TEID) whose mean malicious
probability is >= --threshold for --k consecutive windows is blocked through the controller (block_src, and
block_teid for uplink); without a controller the verdict is only logged.

python -m upf5gdad.collector --csv reports.csv [--model model.pt --threshold 0.9 --k 2 --bmv2 9090]
"""
import argparse
import csv
import json
import signal
import socket
import time

from .report import FEATURES, feature_row, flow_key, parse_report


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--bind', default='0.0.0.0'); ap.add_argument('--port', type=int, default=32766)
    ap.add_argument('--iface', help='read reports from this interface (AF_PACKET, no IP address needed) instead of a UDP socket')
    ap.add_argument('--csv', required=True); ap.add_argument('--raw-offset', type=int, default=0,
                    help='bytes before the Ethernet header in the truncated packet copy (verify on the target)')
    ap.add_argument('--model'); ap.add_argument('--t', type=float, default=1.0)
    ap.add_argument('--threshold', type=float, default=0.9); ap.add_argument('--k', type=int, default=2)
    ap.add_argument('--bmv2', type=int, help='Thrift port of a BMv2 simple_switch')
    ap.add_argument('--events', default='detector_events.jsonl')
    a = ap.parse_args()

    det = None
    if a.model:
        import torch
        from .model import CNN5GDAD
        from .preprocess import normalise_row
        ck = torch.load(a.model, map_location='cpu'); n = ck['n']
        det = CNN5GDAD(n, ck['f']); det.load_state_dict(ck['state_dict']); det.eval()
    ctl = None
    if a.bmv2:
        from cp.bmv2_ctl import Bmv2Controller
        ctl = Bmv2Controller(a.bmv2)

    if a.iface:                        # raw: Ethernet/IPv4/UDP to the report port, payload = report
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800)); s.bind((a.iface, 0))
    else:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((a.bind, a.port))
    s.settimeout(0.2)

    def recv():
        while True:
            data, addr = s.recvfrom(65535)
            if not a.iface:
                return data
            if addr[2] == socket.PACKET_OUTGOING or len(data) < 42 or data[23] != 17:
                continue
            ihl = (data[14] & 15) * 4
            if int.from_bytes(data[14 + ihl + 2:14 + ihl + 4], 'big') == a.port:
                return data[14 + ihl + 8:]
    out = open(a.csv, 'a', newline=''); w = csv.writer(out)
    if out.tell() == 0:
        w.writerow(['ts_s', 'flow_id', 'teid', 'src', 'session_id', 'dropped', 'lut_hit'] + FEATURES)
    ev = open(a.events, 'a')

    def stop(*_):                      # scenario/k8s stop the collector with SIGTERM: keep every received report
        out.flush(); ev.flush(); raise SystemExit(0)
    signal.signal(signal.SIGTERM, stop)
    last_ts, window, streak, win_start, last_flush = {}, {}, {}, time.time(), time.time()
    while True:
        try:
            data = recv()
            r = parse_report(data, a.raw_offset)
            fk = flow_key(r); fid = '%d-%d-%d-%d-%d' % fk
            now = time.time(); iat = int((now - last_ts.get(fid, now)) * 1e6); last_ts[fid] = now
            row = feature_row(r, iat)
            src = '%d.%d.%d.%d' % tuple((fk[0] >> s_) & 255 for s_ in (24, 16, 8, 0))
            w.writerow([f'{now:.6f}', fid, r.teid, src, r.session_id, r.dropped, r.lut_hit] + row)
            if det is not None:
                ent = window.setdefault(fid, {'who': (src, r.teid, r.dir_dl), 'rows': []})
                if len(ent['rows']) < n:
                    ent['rows'].append(normalise_row(row))
        except socket.timeout:
            pass
        if time.time() - last_flush >= 1.0:
            out.flush(); last_flush = time.time()
        if det is not None and time.time() - win_start >= a.t:
            import numpy as np
            import torch
            if window:
                ents = list(window.values())
                x = np.zeros((len(ents), n, len(FEATURES)), dtype=np.float32)
                for j, ent in enumerate(ents):
                    x[j, :len(ent['rows'])] = np.stack(ent['rows'])
                p = det.predict_proba(torch.tensor(x)).numpy()
                agg = {}
                for j, ent in enumerate(ents):
                    agg.setdefault(ent['who'], []).append(float(p[j]))
                for who, ps in agg.items():
                    src, teid, dl = who; m = sum(ps) / len(ps)
                    streak[who] = streak.get(who, 0) + 1 if m >= a.threshold else 0
                    if streak[who] >= a.k:
                        if ctl:
                            ctl.block_src(src)
                            if teid and not dl:
                                ctl.block_teid(teid)
                        ev.write(json.dumps({'ts': time.time(), 'src': src, 'teid': teid, 'dir_dl': dl, 'p_mean': m,
                                             'flows': len(ps), 'action': 'block' if ctl else 'alert'}) + '\n')
                        ev.flush(); streak[who] = -10 ** 9      # once per source
            window.clear(); win_start = time.time(); out.flush()


if __name__ == '__main__':
    main()
