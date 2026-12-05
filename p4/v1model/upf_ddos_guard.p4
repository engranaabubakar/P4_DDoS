/* 5GDAD-UPF for BMv2 (v1model): same pipeline as p4/upf_ddos_guard.p4 (Tofino TNA).
 * Differences: I2E clone instead of mirror, truncate() for the report length, window = 2^20 us of the BMv2 clock. */
#include <core.p4>
#include <v1model.p4>

typedef bit<48> mac_t;
typedef bit<32> ip4_t;

const bit<16> ETHERTYPE_IPV4 = 0x0800;
const bit<8>  PROTO_TCP = 6;
const bit<8>  PROTO_UDP = 17;
const bit<16> GTPU_PORT = 2152;
const bit<8>  GTPU_GPDU = 255;
const bit<8>  GTPU_ECHO_REQ = 1;
const bit<8>  GTPU_EXT_PSC = 0x85;
const bit<2>  ROLE_N3 = 1;
const bit<2>  ROLE_N6 = 2;
const bit<8>  ATK_NONE = 0;
const bit<8>  ATK_MALFORMED = 1;
const bit<8>  ATK_UNKNOWN_TEID = 2;
const bit<8>  ATK_SPOOF = 3;
const bit<8>  ATK_GTP_IN_GTP = 4;
const bit<8>  ATK_QER_RED = 5;
const bit<8>  ATK_BLOCKLIST = 6;
const bit<8>  ATK_UNKNOWN_UE = 7;
const bit<8>  ATK_ECHO_FLOOD = 8;
const bit<32> RPT_ATTACK_PER_SRC = 16;
const bit<32> RAW_MAX = 128;             /* packet bytes kept after the report body */
const bit<16> REPORT_UDP_PORT = 32766;
const bit<2>  METER_RED = 2;

header ethernet_h { mac_t dst; mac_t src; bit<16> ether_type; }
header ipv4_h {
    bit<4> version; bit<4> ihl; bit<6> dscp; bit<2> ecn; bit<16> total_len; bit<16> identification;
    bit<3> flags; bit<13> frag_offset; bit<8> ttl; bit<8> protocol; bit<16> hdr_checksum; ip4_t src; ip4_t dst;
}
header udp_h { bit<16> sport; bit<16> dport; bit<16> len; bit<16> checksum; }
header tcp_h {
    bit<16> sport; bit<16> dport; bit<32> seq; bit<32> ack;
    bit<4> data_offset; bit<4> res; bit<8> flags; bit<16> window; bit<16> checksum; bit<16> urgent;
}
header gtpu_h { bit<3> version; bit<1> pt; bit<1> spare; bit<1> e; bit<1> s; bit<1> pn; bit<8> msg_type; bit<16> msg_len; bit<32> teid; }
header gtpu_opt_h { bit<16> seq; bit<8> npdu; bit<8> next_ext; }
header gtpu_psc_h { bit<8> len; bit<4> pdu_type; bit<4> spare0; bit<1> ppp; bit<1> rqi; bit<6> qfi; bit<8> next_ext; }
header ipv4_udp_peek_h { bit<4> version; bit<4> ihl; bit<64> skip0; bit<8> protocol; bit<16> csum; bit<64> addrs; bit<16> sport; bit<16> dport; }
header report_h {
    bit<8> version; bit<8> verdict; bit<1> dir_dl; bit<1> dropped; bit<1> lut_hit; bit<5> pad0; bit<8> qfi;
    bit<16> session_id; bit<32> teid; bit<32> peer_ip; bit<32> ts_ns; bit<32> flow_pkts; bit<32> sess_pkts; bit<16> ingress_port;
}

struct headers_t {
    ethernet_h rpt_ethernet; ipv4_h rpt_ipv4; udp_h rpt_udp; report_h rpt;
    ethernet_h ethernet; ipv4_h outer_ipv4; udp_h outer_udp; gtpu_h gtpu; gtpu_opt_h gtpu_opt; gtpu_psc_h gtpu_psc;
    ipv4_h ipv4; tcp_h tcp; udp_h udp;
}

struct metadata_t {
    bit<2> role; bit<1> is_ul; bit<1> is_dl; bit<1> to_upf; bit<1> teid_ok; bit<1> has_session; bit<1> blocked;
    @field_list(1) bit<1> do_drop;
    bit<1> do_report;
    @field_list(1) bit<1> lut_hit;
    @field_list(1) bit<8> verdict;
    @field_list(1) bit<16> session_id;
    bit<14> qer_id; bit<16> far_id;
    @field_list(1) bit<8> qfi;
    bit<2> color; bit<16> sport; bit<16> dport; bit<8> tcp_flags; bit<32> win;
    @field_list(1) bit<32> flow_pkts;
    @field_list(1) bit<32> sess_pkts;
    bit<32> flow_idx; bit<32> src_idx;
    @field_list(1) bit<32> peer_ip;
    @field_list(1) bit<32> teid;
    @field_list(1) bit<32> ts_ns;
    @field_list(1) bit<16> in_port;
    @field_list(1) bit<1> is_dl_rpt;
    bit<32> mir_ses;
}

parser UpfParser(packet_in pkt, out headers_t hdr, inout metadata_t meta, inout standard_metadata_t sm) {
    state start {
        meta.in_port = 7w0 ++ sm.ingress_port;
        transition parse_ethernet;
    }
    state parse_ethernet {
        pkt.extract(hdr.ethernet);
        transition select(hdr.ethernet.ether_type) { ETHERTYPE_IPV4: peek_ipv4; default: accept; }
    }
    state peek_ipv4 {
        transition select(pkt.lookahead<ipv4_udp_peek_h>().ihl, pkt.lookahead<ipv4_udp_peek_h>().protocol,
                          pkt.lookahead<ipv4_udp_peek_h>().dport) {
            (5, PROTO_UDP, GTPU_PORT): parse_outer_ipv4;
            default: parse_ipv4;
        }
    }
    state parse_outer_ipv4 {
        pkt.extract(hdr.outer_ipv4); pkt.extract(hdr.outer_udp); pkt.extract(hdr.gtpu);
        meta.teid = hdr.gtpu.teid; meta.peer_ip = hdr.outer_ipv4.src;
        transition select(hdr.gtpu.e, hdr.gtpu.s, hdr.gtpu.pn) { (0, 0, 0): parse_gtpu_payload; default: parse_gtpu_opt; }
    }
    state parse_gtpu_opt {
        pkt.extract(hdr.gtpu_opt);
        transition select(hdr.gtpu_opt.next_ext) { 0: parse_gtpu_payload; GTPU_EXT_PSC: parse_gtpu_psc; default: accept; }
    }
    state parse_gtpu_psc {
        pkt.extract(hdr.gtpu_psc); meta.qfi = (bit<8>)hdr.gtpu_psc.qfi;
        transition select(hdr.gtpu_psc.next_ext) { 0: parse_gtpu_payload; default: accept; }
    }
    state parse_gtpu_payload {
        transition select(hdr.gtpu.msg_type, pkt.lookahead<bit<4>>()) { (GTPU_GPDU, 4): parse_ipv4; default: accept; }
    }
    state parse_ipv4 {
        pkt.extract(hdr.ipv4);
        transition select(hdr.ipv4.ihl, hdr.ipv4.frag_offset, hdr.ipv4.protocol) {
            (5, 0, PROTO_TCP): parse_tcp; (5, 0, PROTO_UDP): parse_udp; default: accept;
        }
    }
    state parse_tcp { pkt.extract(hdr.tcp); meta.sport = hdr.tcp.sport; meta.dport = hdr.tcp.dport; meta.tcp_flags = hdr.tcp.flags; transition accept; }
    state parse_udp { pkt.extract(hdr.udp); meta.sport = hdr.udp.sport; meta.dport = hdr.udp.dport; transition accept; }
}

control UpfVerify(inout headers_t hdr, inout metadata_t meta) { apply { } }

control UpfIngress(inout headers_t hdr, inout metadata_t meta, inout standard_metadata_t sm) {
    counter(256, CounterType.packets_and_bytes) verdict_ctr;
    meter(16384, MeterType.bytes) qer_meter;
    meter(1024, MeterType.packets) echo_meter;
    register<bit<32>>(16384) flow_win; register<bit<32>>(16384) flow_cnt;
    register<bit<32>>(16384) sess_win; register<bit<32>>(16384) sess_cnt;
    register<bit<32>>(4096) rpt_win;   register<bit<32>>(4096) rpt_cnt;

    action mark(bit<8> code) { meta.verdict = code; meta.do_drop = 1; }
    action set_role(bit<2> role) { meta.role = role; }
    table port_role { key = { sm.ingress_port: exact; } actions = { set_role; } default_action = set_role(0); size = 512; }
    action upf_addr_hit() { meta.to_upf = 1; }
    table n3_address { key = { hdr.outer_ipv4.dst: exact; } actions = { upf_addr_hit; NoAction; } default_action = NoAction; size = 64; }
    action block() { meta.blocked = 1; }
    table block_teid { key = { hdr.gtpu.teid: exact; } actions = { block; NoAction; } default_action = NoAction; size = 16384; }
    table block_src  { key = { hdr.ipv4.src: exact; } actions = { block; NoAction; } default_action = NoAction; size = 65536; }
    table block_peer { key = { hdr.outer_ipv4.src: lpm; } actions = { block; NoAction; } default_action = NoAction; size = 1024; }
    action known_teid() { meta.teid_ok = 1; }
    table teid_known { key = { hdr.outer_ipv4.dst: exact; hdr.gtpu.teid: exact; } actions = { known_teid; NoAction; } default_action = NoAction; size = 32768; }
    action ul_session(bit<16> session_id, bit<14> qer_id, bit<16> far_id) {
        meta.has_session = 1; meta.session_id = session_id; meta.qer_id = qer_id; meta.far_id = far_id;
    }
    table ul_pdr {
        key = { hdr.outer_ipv4.dst: exact; hdr.gtpu.teid: exact; hdr.ipv4.src: exact; }
        actions = { ul_session; NoAction; } default_action = NoAction; size = 32768;
    }
    action dl_session(bit<16> session_id, bit<14> qer_id, bit<16> far_id, bit<32> teid, bit<6> qfi) {
        meta.has_session = 1; meta.session_id = session_id; meta.qer_id = qer_id; meta.far_id = far_id;
        meta.teid = teid; meta.qfi = (bit<8>)qfi;
    }
    table dl_pdr { key = { hdr.ipv4.dst: exact; } actions = { dl_session; NoAction; } default_action = NoAction; size = 32768; }

    action decap_forward(bit<9> port, mac_t smac, mac_t dmac) {
        hdr.outer_ipv4.setInvalid(); hdr.outer_udp.setInvalid(); hdr.gtpu.setInvalid(); hdr.gtpu_opt.setInvalid(); hdr.gtpu_psc.setInvalid();
        hdr.ethernet.src = smac; hdr.ethernet.dst = dmac; sm.egress_spec = port;
    }
    action encap_forward(bit<9> port, mac_t smac, mac_t dmac, ip4_t n3_ip, ip4_t gnb_ip) {
        hdr.outer_ipv4.setValid();
        hdr.outer_ipv4 = {4, 5, 0, 0, hdr.ipv4.total_len + 44, 0, 0, 0, 64, PROTO_UDP, 0, n3_ip, gnb_ip};
        hdr.outer_udp.setValid(); hdr.outer_udp = {GTPU_PORT, GTPU_PORT, hdr.ipv4.total_len + 24, 0};
        hdr.gtpu.setValid(); hdr.gtpu = {1, 1, 0, 1, 0, 0, GTPU_GPDU, hdr.ipv4.total_len + 8, meta.teid};
        hdr.gtpu_opt.setValid(); hdr.gtpu_opt = {0, 0, GTPU_EXT_PSC};
        hdr.gtpu_psc.setValid(); hdr.gtpu_psc = {1, 0, 0, 0, 0, meta.qfi[5:0], 0};
        hdr.ethernet.src = smac; hdr.ethernet.dst = dmac; meta.peer_ip = gnb_ip; sm.egress_spec = port;
    }
    action far_drop() { meta.do_drop = 1; }
    table far { key = { meta.far_id: exact; } actions = { decap_forward; encap_forward; far_drop; } default_action = far_drop(); size = 32768; }
    action l2_forward(bit<9> port) { sm.egress_spec = port; }
    action l2_drop() { meta.do_drop = 1; }
    table l2_fwd { key = { hdr.ethernet.dst: exact; } actions = { l2_forward; l2_drop; } default_action = l2_drop(); size = 1024; }
    action sig_forward(bit<9> port) { sm.egress_spec = port; }
    table gtp_signalling { key = { hdr.gtpu.msg_type: exact; } actions = { sig_forward; l2_drop; } default_action = l2_drop(); size = 16; }
    action lut_class(bit<8> cls, bit<1> drop) { meta.lut_hit = 1; meta.verdict = cls; meta.do_drop = drop; }
    table ddos_lut {
        key = { meta.is_dl: exact; hdr.ipv4.protocol: ternary; meta.tcp_flags: ternary; meta.dport: ternary;
                hdr.ipv4.total_len: ternary; meta.flow_pkts: ternary; meta.sess_pkts: ternary; }
        actions = { lut_class; NoAction; } default_action = NoAction; size = 2048;
    }
    action set_report(bit<32> ses) { meta.mir_ses = ses; }
    table report_session { actions = { set_report; NoAction; } default_action = NoAction; size = 1; }

    apply {
        meta.win = (bit<32>)(sm.ingress_global_timestamp >> 20);
        meta.ts_ns = (bit<32>)sm.ingress_global_timestamp * 1000;
        report_session.apply();
        port_role.apply();
        if (hdr.gtpu.isValid()) {
            n3_address.apply(); teid_known.apply(); block_teid.apply(); block_peer.apply();
            hash(meta.src_idx, HashAlgorithm.crc16, 32w0, {hdr.outer_ipv4.src, hdr.gtpu.teid}, 32w4096);
        } else if (hdr.ipv4.isValid()) {
            hash(meta.src_idx, HashAlgorithm.crc16, 32w0, {hdr.ipv4.src}, 32w4096);
        }
        if (hdr.ipv4.isValid()) {
            block_src.apply();
            hash(meta.flow_idx, HashAlgorithm.crc32, 32w0, {hdr.ipv4.src, hdr.ipv4.dst, hdr.ipv4.protocol, meta.sport, meta.dport}, 32w16384);
            bit<32> w; bit<32> c;
            flow_win.read(w, meta.flow_idx); flow_cnt.read(c, meta.flow_idx);
            if (w == meta.win) { c = c + 1; } else { c = 1; }
            flow_win.write(meta.flow_idx, meta.win); flow_cnt.write(meta.flow_idx, c); meta.flow_pkts = c;
            if (hdr.gtpu.isValid()) { ul_pdr.apply(); } else { dl_pdr.apply(); }
        }
        if (meta.role == ROLE_N3 && meta.to_upf == 1) { meta.is_ul = 1; }
        else if (meta.role == ROLE_N6 && hdr.ipv4.isValid() && !hdr.gtpu.isValid()) { meta.is_dl = 1; }
        meta.is_dl_rpt = meta.is_dl;

        if (meta.is_ul == 1) {
            if (hdr.gtpu.version != 1 || hdr.gtpu.pt != 1) { mark(ATK_MALFORMED); }
            else if (hdr.gtpu.msg_type == GTPU_ECHO_REQ) {
                bit<32> pidx; hash(pidx, HashAlgorithm.crc16, 32w0, {hdr.outer_ipv4.src}, 32w1024);
                echo_meter.execute_meter(pidx, meta.color);
                if (meta.color == METER_RED) { mark(ATK_ECHO_FLOOD); } else { gtp_signalling.apply(); }
            }
            else if (hdr.gtpu.msg_type != GTPU_GPDU) { gtp_signalling.apply(); }
            else if (!hdr.ipv4.isValid()) { mark(ATK_MALFORMED); }
            else if (meta.blocked == 1) { mark(ATK_BLOCKLIST); }
            else if (meta.teid_ok == 0) { mark(ATK_UNKNOWN_TEID); }
            else if (meta.has_session == 0) { mark(ATK_SPOOF); }
            else if (hdr.udp.isValid() && hdr.udp.dport == GTPU_PORT) { mark(ATK_GTP_IN_GTP); }
        } else if (meta.is_dl == 1) {
            if (meta.blocked == 1) { mark(ATK_BLOCKLIST); }
            else if (meta.has_session == 0) { mark(ATK_UNKNOWN_UE); }
        } else {
            l2_fwd.apply();
        }

        if (meta.has_session == 1) {
            far.apply();
            qer_meter.execute_meter((bit<32>)meta.qer_id, meta.color);
            bit<32> w2; bit<32> c2;
            sess_win.read(w2, (bit<32>)meta.session_id); sess_cnt.read(c2, (bit<32>)meta.session_id);
            if (w2 == meta.win) { c2 = c2 + 1; } else { c2 = 1; }
            sess_win.write((bit<32>)meta.session_id, meta.win); sess_cnt.write((bit<32>)meta.session_id, c2); meta.sess_pkts = c2;
            if (meta.do_drop == 0) {
                if (meta.color == METER_RED) { mark(ATK_QER_RED); } else { ddos_lut.apply(); }
            }
        }

        if (meta.is_ul == 1 || meta.is_dl == 1) {
            if (meta.verdict != ATK_NONE) {
                bit<32> w3; bit<32> c3;
                rpt_win.read(w3, meta.src_idx); rpt_cnt.read(c3, meta.src_idx);
                if (w3 == meta.win) { c3 = c3 + 1; } else { c3 = 1; }
                rpt_win.write(meta.src_idx, meta.win); rpt_cnt.write(meta.src_idx, c3);
                if (c3 <= RPT_ATTACK_PER_SRC) { meta.do_report = 1; }
            } else if (meta.flow_pkts == 1) {
                meta.do_report = 1;
            }
            if (meta.do_report == 1 && meta.mir_ses != 0) { clone_preserving_field_list(CloneType.I2E, meta.mir_ses, 1); }
        }
        verdict_ctr.count((bit<32>)meta.verdict);
        if (meta.do_drop == 1) { mark_to_drop(sm); }
    }
}

control UpfEgress(inout headers_t hdr, inout metadata_t meta, inout standard_metadata_t sm) {
    counter(1, CounterType.packets_and_bytes) report_ctr;
    action report_encap(mac_t smac, mac_t dmac, ip4_t src, ip4_t dst) {
        /* reported packet length from its own IPv4 header (BMv2 packet_length of a clone is not the frame length) */
        bit<32> raw = 14 + (bit<32>)hdr.ipv4.total_len;
        if (hdr.outer_ipv4.isValid()) { raw = 14 + (bit<32>)hdr.outer_ipv4.total_len; }
        if (raw > RAW_MAX) { raw = RAW_MAX; }
        hdr.rpt_ethernet.setValid(); hdr.rpt_ethernet = {dmac, smac, ETHERTYPE_IPV4};
        hdr.rpt_ipv4.setValid(); hdr.rpt_ipv4 = {4, 5, 46, 0, (bit<16>)raw + 56, 0, 0, 0, 64, PROTO_UDP, 0, src, dst};
        hdr.rpt_udp.setValid(); hdr.rpt_udp = {REPORT_UDP_PORT, REPORT_UDP_PORT, (bit<16>)raw + 36, 0};
        hdr.rpt.setValid();
        hdr.rpt = {1, meta.verdict, meta.is_dl_rpt, meta.do_drop, meta.lut_hit, 0, meta.qfi, meta.session_id, meta.teid,
                   meta.peer_ip, meta.ts_ns, meta.flow_pkts, meta.sess_pkts, meta.in_port};
        truncate(raw + 70);
    }
    action report_off() { mark_to_drop(sm); }
    table report_dst { actions = { report_encap; report_off; } default_action = report_off(); size = 1; }
    apply {
        if (sm.instance_type == 1) {            /* ingress clone = telemetry report */
            report_dst.apply();
            report_ctr.count(0);
        }
    }
}

control UpfChecksum(inout headers_t hdr, inout metadata_t meta) {
    apply {
        update_checksum(hdr.outer_ipv4.isValid(), {hdr.outer_ipv4.version, hdr.outer_ipv4.ihl, hdr.outer_ipv4.dscp, hdr.outer_ipv4.ecn,
            hdr.outer_ipv4.total_len, hdr.outer_ipv4.identification, hdr.outer_ipv4.flags, hdr.outer_ipv4.frag_offset,
            hdr.outer_ipv4.ttl, hdr.outer_ipv4.protocol, hdr.outer_ipv4.src, hdr.outer_ipv4.dst}, hdr.outer_ipv4.hdr_checksum, HashAlgorithm.csum16);
        update_checksum(hdr.rpt_ipv4.isValid(), {hdr.rpt_ipv4.version, hdr.rpt_ipv4.ihl, hdr.rpt_ipv4.dscp, hdr.rpt_ipv4.ecn,
            hdr.rpt_ipv4.total_len, hdr.rpt_ipv4.identification, hdr.rpt_ipv4.flags, hdr.rpt_ipv4.frag_offset,
            hdr.rpt_ipv4.ttl, hdr.rpt_ipv4.protocol, hdr.rpt_ipv4.src, hdr.rpt_ipv4.dst}, hdr.rpt_ipv4.hdr_checksum, HashAlgorithm.csum16);
    }
}

control UpfDeparser(packet_out pkt, in headers_t hdr) { apply { pkt.emit(hdr); } }

V1Switch(UpfParser(), UpfVerify(), UpfIngress(), UpfEgress(), UpfChecksum(), UpfDeparser()) main;
