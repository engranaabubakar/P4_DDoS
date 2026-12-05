"""5GDAD-UPF telemetry report: parsing and per-packet feature extraction.

Wire format (UDP/32766 from the switch, see p4/headers.p4 report_h, 28 bytes, network order), followed by the
first bytes of the packet as emitted by the UPF (mirror-session truncation):
  B version | B verdict | B flags (dir_dl<<7 | dropped<<6 | lut_hit<<5) | B qfi | H session_id | I teid |
  I peer_ip | I ts_ns | I flow_pkts | I sess_pkts | H ingress_port
"""
import ipaddress
import struct
from dataclasses import dataclass, field

REPORT_FMT = '!BBBBHIIIIIH'
REPORT_LEN = struct.calcsize(REPORT_FMT)
assert REPORT_LEN == 28

VERDICTS = {0: 'none', 1: 'malformed', 2: 'unknown_teid', 3: 'spoof', 4: 'gtp_in_gtp', 5: 'qer_red',
            6: 'blocklist', 7: 'unknown_ue', 8: 'echo_flood'}

# Feature order used by preprocessing and the CNN (5GDAD Section III-C feature list, from report + packet bytes)
FEATURES = ['src_ip_hi', 'src_ip_lo', 'dst_ip_hi', 'dst_ip_lo', 'sport', 'dport', 'proto', 'ttl', 'total_len',
            'tcp_flags', 'tcp_window', 'flow_pkts', 'sess_pkts', 'iat_us', 'dir_dl', 'verdict']


@dataclass
class Report:
    version: int
    verdict: int
    dir_dl: int
    dropped: int
    lut_hit: int
    qfi: int
    session_id: int
    teid: int
    peer_ip: str
    ts_ns: int
    flow_pkts: int
    sess_pkts: int
    ingress_port: int
    raw: bytes = b''
    inner: dict = field(default_factory=dict)


def _ipv4(b, off):
    if len(b) < off + 20 or b[off] >> 4 != 4:
        return None
    ihl = (b[off] & 0x0F) * 4
    tot, = struct.unpack_from('!H', b, off + 2)
    d = {'ttl': b[off + 8], 'proto': b[off + 9], 'total_len': tot,
         'src': int.from_bytes(b[off + 12:off + 16], 'big'), 'dst': int.from_bytes(b[off + 16:off + 20], 'big'),
         'l4': off + ihl}
    return d


def parse_inner(raw, raw_offset=0):
    """Return the UE-level IPv4/L4 fields of the reported packet (decapsulates GTP-U if present)."""
    b = raw[raw_offset:]
    if len(b) < 14 or struct.unpack_from('!H', b, 12)[0] != 0x0800:
        return {}
    ip = _ipv4(b, 14)
    if not ip:
        return {}
    if ip['proto'] == 17 and len(b) >= ip['l4'] + 16 and struct.unpack_from('!H', b, ip['l4'] + 2)[0] == 2152:
        g = ip['l4'] + 8
        flags = b[g]
        off = g + 8
        if flags & 0x07:                                  # E | S | PN -> 4 optional bytes, then extension chain
            nxt = b[g + 11] if len(b) > g + 11 else 0
            off = g + 12
            while nxt and len(b) > off:
                ln = b[off] * 4
                nxt = b[off + ln - 1] if len(b) >= off + ln else 0
                off += ln
        inner = _ipv4(b, off)
        if not inner:
            return {}
        ip = inner
    out = {k: ip[k] for k in ('ttl', 'proto', 'total_len', 'src', 'dst')}
    out.update(sport=0, dport=0, tcp_flags=0, tcp_window=0)
    l4 = ip['l4']
    if ip['proto'] in (6, 17) and len(b) >= l4 + 4:
        out['sport'], out['dport'] = struct.unpack_from('!HH', b, l4)
    if ip['proto'] == 6 and len(b) >= l4 + 16:
        out['tcp_flags'] = b[l4 + 13]
        out['tcp_window'], = struct.unpack_from('!H', b, l4 + 14)
    return out


def parse_report(payload, raw_offset=0):
    if len(payload) < REPORT_LEN:
        raise ValueError(f'report too short: {len(payload)} B')
    v, verdict, flags, qfi, sess, teid, peer, ts, fp, sp, port = struct.unpack_from(REPORT_FMT, payload)
    raw = bytes(payload[REPORT_LEN:])
    r = Report(v, verdict, flags >> 7 & 1, flags >> 6 & 1, flags >> 5 & 1, qfi, sess, teid,
               str(ipaddress.IPv4Address(peer)), ts, fp, sp, port, raw)
    r.inner = parse_inner(raw, raw_offset)
    return r


def flow_key(r):
    i = r.inner
    return (i.get('src', 0), i.get('dst', 0), i.get('proto', 0), i.get('sport', 0), i.get('dport', 0))


def feature_row(r, iat_us):
    i = r.inner
    s, d = i.get('src', 0), i.get('dst', 0)
    return [s >> 16, s & 0xFFFF, d >> 16, d & 0xFFFF, i.get('sport', 0), i.get('dport', 0), i.get('proto', 0),
            i.get('ttl', 0), i.get('total_len', 0), i.get('tcp_flags', 0), i.get('tcp_window', 0),
            r.flow_pkts, r.sess_pkts, iat_us, r.dir_dl, r.verdict]


def build_report(verdict=0, dir_dl=0, dropped=0, lut_hit=0, qfi=0, session_id=0, teid=0, peer_ip='0.0.0.0',
                 ts_ns=0, flow_pkts=1, sess_pkts=1, ingress_port=0, raw=b''):
    """Encode a report exactly as the switch does (used by tests and the replay tool)."""
    flags = (dir_dl & 1) << 7 | (dropped & 1) << 6 | (lut_hit & 1) << 5
    return struct.pack(REPORT_FMT, 1, verdict, flags, qfi, session_id, teid,
                       int(ipaddress.IPv4Address(peer_ip)), ts_ns & 0xFFFFFFFF, flow_pkts, sess_pkts, ingress_port) + raw
