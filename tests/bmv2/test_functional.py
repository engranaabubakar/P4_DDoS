"""Functional tests of the 5GDAD-UPF on BMv2 (tests/target.py; run by tests/bmv2/run_all.sh).
Ports: h1 = N3 (gNB side), h2 = N6, h3 = report collector, h4 = GTP-U signalling. Config: config/bmv2_test.json."""
import json
import os
import sys
import time

import pytest
from scapy.all import IP, TCP, UDP, AsyncSniffer, Ether, Raw, sendp
from scapy.contrib.gtp import GTP_U_Header, GTPEchoRequest, GTPHeader, GTPPDUSessionContainer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from tests.target import IF, controller, ctr_name  # noqa: E402
from upf5gdad.report import REPORT_LEN, parse_report  # noqa: E402

CFG = json.load(open(os.path.join(os.path.dirname(__file__), '..', '..', 'config', 'bmv2_test.json')))
N3 = CFG['n3_addresses'][0]; S1, S2, S3 = CFG['sessions']; VICTIM = CFG['n6_victim']; ATT = CFG['n6_attacker']
UPF_MAC = CFG['upf_mac']
ctl = controller()


def gpdu(s, inner, teid=None, ver=1):
    g = GTP_U_Header(teid=s['teid_ul'] if teid is None else teid, gtp_type=255, E=1, next_ex=0x85, version=ver)
    return Ether(dst=UPF_MAC) / IP(src=s['gnb_ip'], dst=N3) / UDP(sport=2152, dport=2152) / g / GTPPDUSessionContainer(type=1, QFI=9) / inner


def run(send_iface, pkts, inter=0.0):
    """Send pkts, return {iface: [frames]} captured on h1..h4 (IPv4 only)."""
    sn = {i: AsyncSniffer(iface=IF[i], filter='ip', store=True) for i in ('h1', 'h2', 'h3', 'h4')}
    for s in sn.values():
        s.start()
    time.sleep(0.3)
    t = time.time()
    sendp(pkts, iface=IF[send_iface], inter=inter, verbose=False)
    run.send_s = time.time() - t
    time.sleep(float(os.environ.get('SETTLE_S', 0.8)))   # time for the switch to process and the sniffers to catch up
    out = {}
    for i, s in sn.items():
        s.stop(); out[i] = [p for p in s.results if not (i == send_iface and p in pkts)]
    out[send_iface] = [p for p in out[send_iface] if bytes(p) not in {bytes(x) for x in pkts}]
    return out


def reports(frames):
    r = []
    for f in frames:
        if UDP in f and f[UDP].dport == 32766:
            b = bytes(f[UDP].payload)
            assert f[IP].len == len(bytes(f[IP])), 'report IPv4 total length'
            assert len(b) >= REPORT_LEN
            rep = parse_report(b); rep.rx_time = float(f.time); r.append(rep)
    return r


def ctr(verdict):
    return ctl.counter(ctr_name(), verdict)['packets']


def test_uplink_decap_and_report():
    inner = IP(src=S1['ue_ip'], dst=VICTIM) / TCP(sport=40001, dport=443, flags='S') / Raw(b'a' * 20)
    o = run('h1', gpdu(S1, inner))
    n6 = [p for p in o['h2'] if IP in p and p[IP].src == S1['ue_ip']]
    assert len(n6) == 1 and UDP not in n6[0] and n6[0][TCP].dport == 443 and n6[0][Ether].dst == S1['n6_dmac']
    rp = [r for r in reports(o['h3']) if r.inner.get('sport') == 40001]      # only this flow (veths emit IPv6 ND/MLD on their own)
    assert len(rp) == 1 and rp[0].verdict == 0 and rp[0].teid == S1['teid_ul'] and rp[0].session_id == 1 and rp[0].dir_dl == 0
    assert rp[0].peer_ip == S1['gnb_ip'] and rp[0].inner['src'] == int.from_bytes(bytes(map(int, S1['ue_ip'].split('.'))), 'big')


def test_downlink_encap():
    p = Ether(dst=UPF_MAC) / IP(src=VICTIM, dst=S1['ue_ip']) / UDP(sport=5001, dport=6000) / Raw(b'b' * 30)
    o = run('h2', p)
    n3 = [x for x in o['h1'] if IP in x and x[IP].dst == S1['gnb_ip']]
    assert len(n3) == 1
    x = n3[0]
    assert x[IP].src == N3 and x[UDP].dport == 2152 and x[GTP_U_Header].teid == S1['teid_dl']
    assert x[GTPPDUSessionContainer].QFI == 9
    inner = x[GTPPDUSessionContainer].payload
    assert inner[IP].dst == S1['ue_ip'] and inner[UDP].dport == 6000
    chk = IP(bytes(x[IP])); c = chk.chksum; del chk.chksum
    assert IP(bytes(chk)).chksum == c, 'outer IPv4 checksum'
    assert x[IP].len == len(bytes(x[IP])) and x[UDP].len == x[IP].len - 20 and x[GTP_U_Header].length == x[UDP].len - 16


@pytest.mark.parametrize('name,pkt,verdict', [
    ('unknown_teid', lambda: gpdu(S1, IP(src=S1['ue_ip'], dst=VICTIM) / UDP(dport=80), teid=0xDEAD), 2),
    ('spoof', lambda: gpdu(S1, IP(src='10.99.0.7', dst=VICTIM) / UDP(dport=80)), 3),
    ('gtp_in_gtp', lambda: gpdu(S1, IP(src=S1['ue_ip'], dst=N3) / UDP(sport=2152, dport=2152) / GTP_U_Header(teid=1) / IP() / UDP()), 4),
    ('malformed_version', lambda: gpdu(S1, IP(src=S1['ue_ip'], dst=VICTIM) / UDP(dport=80), ver=2), 1),
])
def test_uplink_guards(name, pkt, verdict):
    before = ctr(verdict)
    o = run('h1', pkt())
    assert not [p for p in o['h2'] if IP in p], f'{name}: must not reach N6'
    rp = reports(o['h3'])
    assert len(rp) == 1 and rp[0].verdict == verdict and rp[0].dropped == 1
    assert ctr(verdict) == before + 1


def test_downlink_unknown_ue():
    o = run('h2', Ether(dst=UPF_MAC) / IP(src=ATT, dst='10.45.9.9') / TCP(dport=22, flags='S'))
    assert not [p for p in o['h1'] if IP in p]
    rp = reports(o['h3']); assert len(rp) == 1 and rp[0].verdict == 7 and rp[0].dir_dl == 1


def test_lut_classifier():
    o = run('h1', gpdu(S1, IP(src=S1['ue_ip'], dst=VICTIM) / UDP(sport=1234, dport=9999)))
    assert not [p for p in o['h2'] if IP in p]
    rp = reports(o['h3']); assert len(rp) == 1 and rp[0].verdict == 16 and rp[0].lut_hit == 1


def test_qer_meter():
    pk = [gpdu(S3, IP(src=S3['ue_ip'], dst=VICTIM) / UDP(sport=2000 + i, dport=80) / Raw(b'q' * 900)) for i in range(60)]
    before = ctr(5)
    o = run('h1', pk)
    fwd = len([p for p in o['h2'] if IP in p and p[IP].src == S3['ue_ip']])
    red = ctr(5) - before
    size = len(pk[0])                                # BMv2 bytes meter: length of the received frame
    limit = (S3['burst_bytes'] + S3['mbr_bps'] / 8 * (run.send_s + float(os.environ.get('SETTLE_S', 0.8)))) / size   # + settle: processing lag
    assert fwd + red == 60 and red > 0 and 1 <= fwd <= limit + 2, (fwd, red, round(limit, 1), round(run.send_s, 3))


def test_echo_policer():
    pk = [Ether(dst=UPF_MAC) / IP(src=S1['gnb_ip'], dst=N3) / UDP(sport=2152, dport=2152) / GTPHeader(gtp_type=1, teid=0, seq=i, S=1) /
          GTPEchoRequest() for i in range(40)]
    before = ctr(8)
    o = run('h1', pk)
    fw = [p for p in o['h4'] if UDP in p and p[UDP].dport == 2152]
    sig = len(fw)
    # meter = 10 pps, burst 5: allowed = burst + rate x time over which the target processed the burst
    span = float(fw[-1].time - fw[0].time) if len(fw) > 1 else 0.0
    assert sig + (ctr(8) - before) == 40 and 1 <= sig <= 8 + 10 * span and ctr(8) > before, (sig, round(span, 2))


def test_report_gate_and_cap():
    flow = [gpdu(S2, IP(src=S2['ue_ip'], dst=VICTIM) / UDP(sport=3333, dport=443) / Raw(b'f' * 50)) for _ in range(30)]
    o = run('h1', flow)
    rp = [r for r in reports(o['h3']) if r.inner.get('sport') == 3333]
    assert 1 <= len(rp) <= 2, len(rp)          # one per flow and window (2 if the burst crosses a window edge)
    att = [gpdu(S2, IP(src=S2['ue_ip'], dst=VICTIM) / UDP(dport=80), teid=0xBEEF) for _ in range(100)]
    o = run('h1', att)
    rp = [r for r in reports(o['h3']) if r.verdict == 2]
    # capped at 16 per source and window; windows are >= 1.048 s on every target (2^20 us on BMv2, 2^30 ns on TNA/PSA), so
    # the burst touches at most floor(span / 1.048) + 2 windows (span from the report arrival times; slow targets spread it)
    span = max(r.rx_time for r in rp) - min(r.rx_time for r in rp) if rp else 0.0
    nwin = int(span / 1.048) + 2
    assert 16 <= len(rp) <= 16 * nwin, (len(rp), round(span, 2), nwin)


def test_blocklist_from_controller():
    ctl.block_src(S2['ue_ip'])
    o = run('h1', gpdu(S2, IP(src=S2['ue_ip'], dst=VICTIM) / UDP(sport=4444, dport=80)))
    assert not [p for p in o['h2'] if IP in p]
    rp = reports(o['h3']); assert len(rp) == 1 and rp[0].verdict == 6
