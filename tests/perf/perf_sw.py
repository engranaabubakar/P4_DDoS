"""Forwarding latency and throughput of the UPF on BMv2 (simple_switch), one host clock.

Uplink GTP-U from logical port 1 (IF h1) is decapsulated to logical port 2 (IF h2). Same sessions as the scenario, with
the in-switch classifier empty and the QER rate above the offered load, so the measurement is the forwarding path.
Latency: LAT_N packets at LAT_PPS, kernel timestamps of the outgoing copy on h1 and of the arrival on h2, paired by IP id.
Throughput: each offered rate for TPUT_S seconds from SENDERS processes; offered = h1 tx_packets, delivered = h2
rx_packets (sysfs counters of the veth pair). Uses tests.target (IFACES).

python3 tests/perf/perf_sw.py --out DIR [--rates 1000,5000,...]
"""
import argparse
import json
import multiprocessing as mp
import os
import socket
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'bmv2'))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from scapy.all import IP, UDP, AsyncSniffer, Ether, Raw  # noqa: E402
from scapy.contrib.gtp import GTP_U_Header  # noqa: E402

import scenario as sc  # noqa: E402
from tests.target import IF, controller, install  # noqa: E402


def packets(c, n, size=100, base_id=0):
    S = [s for s in c['sessions'] if s['session_id'] not in sc.ATT_UE]; n3 = c['n3_addresses'][0]; out = []
    for i in range(n):
        s = S[i % len(S)]
        inner = IP(src=s['ue_ip'], dst=c['n6_victim'], id=(base_id + i) & 0xffff) / UDP(sport=10000 + i % 1000, dport=443) / Raw(b'p' * (size - 28))
        out.append(bytes(Ether(dst=c['upf_mac']) / IP(src=s['gnb_ip'], dst=n3) / UDP(sport=2152, dport=2152) /
                         GTP_U_Header(teid=s['teid_ul'], gtp_type=255) / inner))
    return out


def ctr(ifc, d):
    return int(open(f'/sys/class/net/{ifc}/statistics/{d}_packets').read())


def sender(ifc, frames, pps, dur, t0):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind((ifc, 0))
    while time.time() < t0:
        time.sleep(0.001)
    n, i, end = 0, 0, t0 + dur
    while True:
        now = time.time()
        if now >= end:
            break
        due = int((now - t0) * pps)
        while n < due:
            try:
                s.send(frames[i]); n += 1; i = (i + 1) % len(frames)
            except OSError:            # transmit queue full: count as not offered
                break
        time.sleep(0.0002)


def latency(c, n, pps, h1, h2):
    fr = packets(c, n)
    tx = AsyncSniffer(iface=h1, filter='udp port 2152', store=True); rx = AsyncSniffer(iface=h2, filter='ip and not udp port 2152', store=True)
    tx.start(); rx.start(); time.sleep(1.5)
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind((h1, 0))
    for f in fr:
        s.send(f); time.sleep(1.0 / pps)
    time.sleep(3); tx.stop(); rx.stop()
    T = {}
    for x in tx.results:
        if GTP_U_Header in x and IP in x[GTP_U_Header].payload:
            T.setdefault(x[GTP_U_Header].payload[IP].id, float(x.time))
    Rr = {}
    for x in rx.results:
        if IP in x:
            Rr.setdefault(x[IP].id, float(x.time))
    d = sorted((Rr[k] - T[k]) * 1e6 for k in T if k in Rr)
    q = lambda p: round(d[min(len(d) - 1, int(p * len(d)))], 1) if d else None
    return {'sent': n, 'tx_seen': len(T), 'rx_matched': len(d), 'pps': pps,
            'latency_us': {'min': q(0), 'p50': q(0.5), 'p90': q(0.9), 'p99': q(0.99), 'max': q(1.0),
                           'mean': round(sum(d) / len(d), 1) if d else None}}


def throughput(c, rates, dur, senders, h1, h2):
    fr = packets(c, 2000, size=64); out = []
    for r in rates:
        t0 = time.time() + 1.0; a1, a2 = ctr(h1, 'tx'), ctr(h2, 'rx')
        ps = [mp.Process(target=sender, args=(h1, fr, r / senders, dur, t0)) for _ in range(senders)]
        [p.start() for p in ps]; [p.join() for p in ps]; time.sleep(2)
        tx, rx = ctr(h1, 'tx') - a1, ctr(h2, 'rx') - a2
        out.append({'offered_pps_target': r, 'tx': tx, 'rx': rx, 'tx_pps': round(tx / dur), 'rx_pps': round(rx / dur),
                    'loss_pct': round(100 * (tx - rx) / tx, 3) if tx else None})
        print(json.dumps(out[-1]), flush=True)
        if tx and (tx - rx) / tx > 0.5:   # far past saturation: stop
            break
    return out


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--out', required=True)
    ap.add_argument('--rates', default=os.environ.get('RATES', '1000,2000,5000,10000,20000,50000,100000,200000,400000'))
    a = ap.parse_args(); os.makedirs(a.out, exist_ok=True)
    c = sc.config(); c['lut'] = []
    for s in c['sessions']:
        s.update(mbr_bps=100_000_000_000, burst_bytes=10_000_000)
    u = controller(); install(u, c)
    if hasattr(u, 'close'):
        u.close()
    time.sleep(float(os.environ.get('SETTLE_S', 2)))
    h1, h2 = IF['h1'], IF['h2']
    res = {'target': os.environ.get('TARGET', 'bmv2'), 'cpus': os.cpu_count(), 'load_start': open('/proc/loadavg').read().split()[:3]}
    res['latency'] = latency(c, int(os.environ.get('LAT_N', 2000)), float(os.environ.get('LAT_PPS', 200)), h1, h2)
    print(json.dumps(res['latency']), flush=True)
    res['throughput'] = throughput(c, [int(x) for x in a.rates.split(',')], float(os.environ.get('TPUT_S', 5)),
                                   int(os.environ.get('SENDERS', 2)), h1, h2)
    ok = [t for t in res['throughput'] if t['loss_pct'] is not None and t['loss_pct'] <= 0.1]
    res['max_rx_pps'] = max((t['rx_pps'] for t in res['throughput']), default=None)
    res['max_lossless_tx_pps'] = max((t['tx_pps'] for t in ok), default=None)
    res['load_end'] = open('/proc/loadavg').read().split()[:3]
    json.dump(res, open(f'{a.out}/perf_results.json', 'w'), indent=1)
    print('max_rx_pps', res['max_rx_pps'], 'max_lossless_tx_pps', res['max_lossless_tx_pps'])


if __name__ == '__main__':
    main()
