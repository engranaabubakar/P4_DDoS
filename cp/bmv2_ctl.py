"""5GDAD-UPF control plane for BMv2 (simple_switch_CLI / Thrift): installs a configuration file (config/*.json).

python cp/bmv2_ctl.py --config config/example_upf.json [--thrift-port 9090] [--print]
"""
import argparse
import json
import re
import subprocess

I, E = 'UpfIngress.', 'UpfEgress.'
ROLE = {'none': 0, 'n3': 1, 'n6': 2}


def rate_per_us(per_second):
    return f'{per_second / 1e6:.9f}'


def commands(c):
    n3 = c['n3_addresses'][0]
    out = [f'table_add {I}port_role {I}set_role {p} => {ROLE[r]}' for p, r in c['ports'].items()]
    out += [f'table_add {I}n3_address {I}upf_addr_hit {a} =>' for a in c['n3_addresses']]
    for s in c['sessions']:
        sid = s['session_id']; ful, fdl = 2 * sid, 2 * sid + 1
        out += [
            f"table_add {I}teid_known {I}known_teid {n3} {s['teid_ul']} =>",
            f"table_add {I}ul_pdr {I}ul_session {n3} {s['teid_ul']} {s['ue_ip']} => {sid} {sid} {ful}",
            f"table_add {I}dl_pdr {I}dl_session {s['ue_ip']} => {sid} {sid} {fdl} {s['teid_dl']} {s.get('qfi', 9)}",
            f"table_add {I}far {I}decap_forward {ful} => {s['n6_port']} {s['n6_smac']} {s['n6_dmac']}",
            f"table_add {I}far {I}encap_forward {fdl} => {s['n3_port']} {s['n3_smac']} {s['n3_dmac']} {n3} {s['gnb_ip']}",
            f"meter_set_rates {I}qer_meter {sid} {rate_per_us(s['mbr_bps'] / 8)}:{s.get('burst_bytes', 64000)} "
            f"{rate_per_us(s['mbr_bps'] / 8)}:{s.get('burst_bytes', 64000)}",
        ]
    ep = c.get('echo_policer', {'pps': 100, 'burst': 20})
    out += [f"meter_set_rates {I}echo_meter {i} {rate_per_us(ep['pps'])}:{ep['burst']} {rate_per_us(ep['pps'])}:{ep['burst']}"
            for i in range(1024)]
    if 'signalling_port' in c:
        out += [f"table_add {I}gtp_signalling {I}sig_forward {t} => {c['signalling_port']}" for t in (1, 2, 26, 254)]
    r = c['report']
    out += [f"mirroring_add {r['session']} {r['port']}",
            f"table_set_default {I}report_session {I}set_report {r['session']}",
            f"table_set_default {E}report_dst {E}report_encap {r['smac']} {r['dmac']} {r['src']} {r['dst']}"]
    for e in c.get('lut', []):
        k = ' '.join(f'{e[f][0]}&&&{e[f][1]}' for f in ('proto', 'tcp_flags', 'dport', 'total_len', 'flow_pkts', 'sess_pkts'))
        out.append(f"table_add {I}ddos_lut {I}lut_class {e['dir_dl']} {k} => {e['cls']} {e['drop']} {e.get('priority', 1)}")
    return out


class Bmv2Controller:
    """Mitigation backend for the collector (block_src, block_teid, counter)."""
    def __init__(self, thrift_port=9090):
        self.port = thrift_port

    def run(self, cmds):
        r = subprocess.run(['simple_switch_CLI', '--thrift-port', str(self.port)], input='\n'.join(cmds) + '\n',
                           text=True, capture_output=True)
        if r.returncode != 0 or 'Error' in r.stdout:
            raise RuntimeError(r.stdout[-500:] + r.stderr[-500:])
        return r.stdout

    def block_src(self, addr):
        return self.run([f'table_add {I}block_src {I}block {addr} =>'])

    def block_teid(self, teid):
        return self.run([f'table_add {I}block_teid {I}block {teid} =>'])

    def counter(self, name, index):
        out = self.run([f'counter_read {name} {index}'])
        m = re.search(r'\((\d+) bytes, (\d+) packets\)', out)
        return {'bytes': int(m.group(1)), 'packets': int(m.group(2))}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--config', required=True); ap.add_argument('--thrift-port', type=int, default=9090)
    ap.add_argument('--print', action='store_true', help='print the commands instead of sending them')
    a = ap.parse_args()
    cmds = commands(json.load(open(a.config)))
    if a.print:
        print('\n'.join(cmds)); return
    Bmv2Controller(a.thrift_port).run(cmds)
    print(f'installed {len(cmds)} commands')


if __name__ == '__main__':
    main()
