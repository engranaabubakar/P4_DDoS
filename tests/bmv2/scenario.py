"""5GDAD closed loop on BMv2: traffic -> UPF -> telemetry reports -> collector -> CNN -> controller -> blocklist.

Phase 1  training traffic (benign UEs + uplink GTP-U floods + downlink flood), reports collected to train.csv
Phase 2  CNN trained on train.csv (labels = generator manifest attackers.json)
Phase 3  live run with the trained model: new traffic (other seed), attacks start at ATTACK_AT; the collector blocks
         sources through the controller. Delivered packets are counted at N6 (uplink) and N3 (downlink).
Everything is written to --out; no number is produced outside this script's own measurements."""
import argparse
import json
import os
import random
import subprocess
import sys
import threading
import time

from scapy.all import IP, TCP, UDP, AsyncSniffer, Ether, Raw, sendp, wrpcap
from scapy.contrib.gtp import GTP_U_Header

ROOT = os.path.join(os.path.dirname(__file__), '..', '..')
sys.path.insert(0, ROOT)
from tests.target import IF, TARGET, collector_args, controller, ctr_name, install, remap  # noqa: E402
from traffic.gtpu_attacks import build  # noqa: E402
from tests.paced import counts, send_paced  # noqa: E402

N_UE, ATT_UE = 20, (19, 20)          # sessions 19 and 20 are the uplink attackers
DL_VICTIM_UE = 5
ATTACK_AT, LIVE_S, TRAIN_S = 4.0, 14.0, 40.0


def config():
    c = json.load(open(os.path.join(ROOT, 'config', 'example_upf.json')))
    c.pop('_comment', None)
    c.update(ports={'1': 'n3', '2': 'n6'}, signalling_port=4, lut=[],
             report={'session': 7, 'port': 3, 'max_len': 0, 'smac': '02:00:00:00:00:01', 'dmac': '02:00:00:00:00:fe',
                     'src': '198.51.100.1', 'dst': '198.51.100.254'})
    base = c['sessions'][0]
    c['sessions'] = [dict(base, session_id=i, teid_ul=4096 + i, teid_dl=8192 + i, ue_ip=f'10.45.1.{i}',
                          gnb_ip=f'198.51.100.{10 + i % 3}', mbr_bps=1_000_000_000) for i in range(1, N_UE + 1)]
    return remap(c)


def dl_benign(c, sessions, count, seed):
    rnd = random.Random(seed); out = []
    for i in range(count):
        s = sessions[i % len(sessions)]
        l4 = UDP(sport=rnd.choice([443, 53, 5001]), dport=rnd.randint(1024, 65535)) if i % 2 else \
            TCP(sport=rnd.choice([80, 443]), dport=rnd.randint(1024, 65535), flags='A')
        out.append(Ether(dst=c['upf_mac']) / IP(src=c['n6_victim'], dst=s['ue_ip']) / l4 / Raw(b'd' * rnd.randint(20, 1200)))
    return out


def traffic(c, seed, benign_n, attack_n):
    S = c['sessions']; good = [s for s in S if s['session_id'] not in ATT_UE]; bad = [s for s in S if s['session_id'] in ATT_UE]
    ub, _ = build('benign', c, benign_n, seed=seed, sessions=good)
    ua, att = build('gtpu_flood', c, attack_n, seed=seed + 1, sessions=bad)
    dv = [s for s in S if s['session_id'] == DL_VICTIM_UE]
    da, att_dl = build('dl_flood', c, attack_n // 2, seed=seed + 2, sessions=dv)
    db = dl_benign(c, good, benign_n // 2, seed + 3)
    labels = {'inner_src': att['inner_src'], 'teid': att['teid'], 'n6_src': att_dl['n6_src']}
    return ub, ua, db, da, labels


def send_mixed(iface, benign, attack, duration, attack_at, t0, sent=None):
    """Benign over the whole phase, attack from attack_at, both at fixed rates (tests/paced.py)."""
    r = send_paced(iface, benign, attack, duration, attack_at, t0)
    if sent is not None:
        sent[iface] = r
    return r['benign'], r['attack']


def collector(args, log):
    return subprocess.Popen([sys.executable, '-m', 'upf5gdad.collector'] + args, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--out', required=True); ap.add_argument('--thrift-port', type=int, default=9090)
    a = ap.parse_args(); os.makedirs(a.out, exist_ok=True)
    c = config(); json.dump(c, open(f'{a.out}/scenario_config.json', 'w'), indent=1)
    ctl = controller(); install(ctl, c)
    res = {'sessions': N_UE, 'attacker_sessions': list(ATT_UE), 'dl_victim_session': DL_VICTIM_UE}

    # ---- phase 1: training traffic
    ub, ua, db, da, labels = traffic(c, 11, *counts(TRAIN_S, 0))
    json.dump(labels, open(f'{a.out}/attackers_train.json', 'w'), indent=1)
    log = open(f'{a.out}/collector_train.log', 'w')
    p = collector(['--csv', f'{a.out}/train.csv', '--events', f'{a.out}/train_events.jsonl'], log); time.sleep(2)
    t0 = time.time()
    th = [threading.Thread(target=send_mixed, args=(IF['h1'], ub, ua, TRAIN_S, 0, t0)), threading.Thread(target=send_mixed, args=(IF['h2'], db, da, TRAIN_S, 0, t0))]
    [x.start() for x in th]; [x.join() for x in th]; time.sleep(2); p.terminate(); p.wait()
    res['train_reports'] = sum(1 for _ in open(f'{a.out}/train.csv')) - 1

    # ---- phase 2: train the CNN
    r = subprocess.run([sys.executable, '-m', 'upf5gdad.train', '--csv', f'{a.out}/train.csv', '--attackers', f'{a.out}/attackers_train.json',
                        '--out', f'{a.out}/model.pt', '--epochs', '9', '--t', '1.0', '--n', '16'], cwd=ROOT, capture_output=True, text=True)
    open(f'{a.out}/train.log', 'w').write(r.stdout + r.stderr)
    res['train'] = json.load(open(f'{a.out}/model.pt.metrics.json'))

    # ---- phase 3: live closed loop on a fresh blocklist (new traffic seed)
    ub, ua, db, da, labels = traffic(c, 101, *counts(LIVE_S, ATTACK_AT))
    json.dump(labels, open(f'{a.out}/attackers_live.json', 'w'), indent=1)
    bad_ul = set(labels['inner_src']); bad_dl = set(labels['n6_src'])
    log = open(f'{a.out}/collector_live.log', 'w')
    p = collector(['--csv', f'{a.out}/live.csv', '--events', f'{a.out}/live_events.jsonl', '--model', f'{a.out}/model.pt',
                   '--threshold', '0.9', '--k', '2', '--t', '1.0'] + collector_args(), log); time.sleep(3)
    rx = {'n6': AsyncSniffer(iface=IF['h2'], filter='ip and not udp port 2152', store=True),
          'n3': AsyncSniffer(iface=IF['h1'], filter='udp port 2152', store=True)}
    [s.start() for s in rx.values()]; time.sleep(0.5)
    t0 = time.time(); sent = {}
    th = [threading.Thread(target=send_mixed, args=(IF['h1'], ub, ua, LIVE_S, ATTACK_AT, t0, sent)),
          threading.Thread(target=send_mixed, args=(IF['h2'], db, da, LIVE_S, ATTACK_AT, t0, sent))]
    [x.start() for x in th]; [x.join() for x in th]; time.sleep(1.5)
    [s.stop() for s in rx.values()]; p.terminate(); p.wait()

    ev = [json.loads(l) for l in open(f'{a.out}/live_events.jsonl')] if os.path.exists(f'{a.out}/live_events.jsonl') else []
    blocks = {e['src']: e['ts'] - t0 for e in ev if e['action'] == 'block'}
    # delivered packets (own capture): uplink at N6 by inner source, downlink at N3 by inner source
    # only frames sent by the switch (FAR rewrites the source MAC to the UPF MAC); the sniffers also see what scapy sends
    upf = c['sessions'][0]['n6_smac']
    n6 = [x for x in rx['n6'].results if IP in x and x[Ether].src == upf]
    n3 = [x for x in rx['n3'].results if GTP_U_Header in x and x[Ether].src == upf and IP in x[GTP_U_Header].payload]
    wrpcap(f'{a.out}/live_n6_from_upf.pcap', n6); wrpcap(f'{a.out}/live_n3_from_upf.pcap', n3)
    up = [(float(x.time) - t0, x[IP].src) for x in n6]
    dn = [(float(x.time) - t0, x[GTP_U_Header].payload[IP].src) for x in n3]
    att_srcs = bad_ul | bad_dl
    def dlv(rows, srcs, lo, hi): return sum(1 for t, s in rows if s in srcs and lo <= t < hi)
    res['live'] = {
        'attack_start_s': ATTACK_AT, 'run_s': LIVE_S, 'sent': sent,
        'blocked_sources': {s: round(t, 3) for s, t in blocks.items()},
        'detected_attackers': sorted(set(blocks) & att_srcs), 'missed_attackers': sorted(att_srcs - set(blocks)),
        'false_blocks': sorted(set(blocks) - att_srcs),
        'time_to_block_s': {s: round(blocks[s] - ATTACK_AT, 3) for s in set(blocks) & att_srcs},
        'attack_delivered_before_block': {s: dlv(up + dn, {s}, ATTACK_AT, blocks.get(s, 1e9)) for s in att_srcs},
        'attack_delivered_after_block': {s: dlv(up + dn, {s}, blocks[s] + 0.5, 1e9) for s in set(blocks) & att_srcs},
        'benign_uplink_delivered': sum(1 for t, s in up if s not in att_srcs),
        'benign_downlink_delivered': sum(1 for t, s in dn if s not in att_srcs),
        'attack_uplink_delivered_total': sum(1 for t, s in up if s in att_srcs),
        'attack_downlink_delivered_total': sum(1 for t, s in dn if s in att_srcs),
        'live_reports': sum(1 for _ in open(f'{a.out}/live.csv')) - 1,
        'verdict_counters': {v: ctl.counter(ctr_name(), v) for v in (0, 6)}, 'target': TARGET,
    }
    json.dump(res, open(f'{a.out}/scenario_results.json', 'w'), indent=1)
    print(json.dumps(res, indent=1))


if __name__ == '__main__':
    main()
