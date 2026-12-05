# 5GDAD-UPF on BMv2

This repository is a P4 5G User Plane Function (UPF) with in-network DDoS defence. It implements 5GDAD (R. Abu Bakar et al., IEEE HPSR 2024) on the BMv2 software switch (`simple_switch`, v1model).

The pieces work as follows:
- **Switch:** forwards GTP-U traffic, enforces per-session policies, and sends a telemetry report per flow and window.
- **Collector:** turns the reports into features (5GDAD Algorithm 2) and classifies them with the 5GDAD CNN (Table I).
- **Controller:** blocks the flagged sources in the switch.

Everything runs in one Docker container or one k3s pod, with no hardware.

![architecture](docs/architecture.png)

## Data plane

| Mechanism | Verdict code | Attack |
|---|---|---|
| GTP-U sanity (version, PT, extension chain, IPv4 inner) | 1 | malformed GTP-U |
| `teid_known`: drop G-PDUs with an unknown TEID | 2 | random-TEID flood |
| Uplink PDR keyed on N3 address + TEID + UE address | 3 | UE source spoofing |
| Inner UDP/2152 dropped | 4 | GTP-in-GTP |
| Per-session QER meter (uplink and downlink) | 5 | volumetric flood from or to a UE |
| Blocklist on TEID / source / gNB prefix (set by the CNN) | 6 | sources the CNN flags |
| Downlink PDR miss | 7 | UE pool scan from N6 |
| Per-peer echo-request policer | 8 | GTP-U echo flood |
| Ternary LUT on flow/session window counters | 16–255 | classes from an offline model |

**Forwarding:**
- **Uplink:** decapsulates GTP-U.
- **Downlink:** encapsulates in GTP-U with a PDU Session Container (QFI).

**Telemetry:**
- **Report rate:** one report per flow per window (~1 s). Attack verdicts are capped at 16 reports per source per window.
- **Report format:** a 28 B header plus the first 128 B of the packet, sent over UDP/32766 to the collector.

## Layout

| Path | Contents |
|---|---|
| `p4/v1model/upf_ddos_guard.p4` | the UPF P4 program (BMv2, v1model) |
| `cp/bmv2_ctl.py` | control plane: installs a configuration through `simple_switch_CLI`; block/unblock for the detector |
| `upf5gdad/` | report parser, Algorithm 2 features, CNN, training, collector/detector |
| `traffic/gtpu_attacks.py` | benign traffic and 7 attack scenarios; writes `attackers.json` (the labels) |
| `config/` | `example_upf.json` (sessions, ports, report), `bmv2_test.json` (functional tests) |
| `tests/` | `test_pipeline.py` (offline), `bmv2/test_functional.py`, `bmv2/scenario.py` (closed loop), `perf/perf_sw.py` (latency/throughput), `bmv2/run_all.sh` |
| `Dockerfile`, `k8s/job.yaml` | test image and k3s job |

## Deployment, step by step

You need:
- a Linux host (x86-64) with Docker
- about 6 GB of free disk for the images
- for steps 6–7, also k3s

### Step 1. Get the code

```bash
git clone https://github.com/engranaabubakar/P4_DDoS.git
cd P4_DDoS
```

### Step 2. Pull the P4 compiler and BMv2 images

```bash
docker pull p4lang/p4c:latest
docker pull p4lang/behavioral-model:latest
```

### Step 3. Build the image

```bash
docker build -t p4ddos-5gdad-upf:test .
```

The build:
1. compiles `p4/v1model/upf_ddos_guard.p4` with `p4c`
2. installs PyTorch (CPU), scapy and pytest on top of `behavioral-model`
3. copies the code into `/opt/upf`

### Step 4. Run the functional tests and the 5GDAD closed loop

```bash
mkdir -p results
docker run --rm --network none --cap-add NET_ADMIN -e OUT=/out -v $PWD/results:/out p4ddos-5gdad-upf:test
```

**Setup inside the container:**
1. Creates four veth ports:
   - 1 = N3 (gNB side)
   - 2 = N6
   - 3 = report collector
   - 4 = GTP-U signalling
2. Starts `simple_switch` and installs `config/bmv2_test.json`.
3. Runs the 17 functional tests, one per mechanism of the table above.

**5GDAD closed loop** (`tests/bmv2/scenario.py`), with 20 UE sessions:
1. **Training traffic.** Benign traffic plus GTP-U floods from 2 UEs and a downlink flood from an N6 host. Labels come from the traffic generator.
2. **Reports.** The switch sends reports, and the collector writes them to `train.csv`.
3. **CNN training.** `upf5gdad.train` trains the CNN on `train.csv` and stores the held-out test-split metrics.
4. **Live run (14 s).** Attacks start at 4 s.
   - The collector runs the CNN every 1 s window.
   - A source is blocked after k = 2 consecutive windows with mean malicious probability ≥ 0.9.
   - Blocking goes through the switch control plane.
5. **Analysis.** Delivered packets are counted from captures on the N3 and N6 ports.

**Output in `results/`:**
- `summary.txt`, `tests.txt` and `tests.xml`
- `scenario/scenario_results.json`: CNN metrics, blocked sources, time to block, delivered packets, verdict counters
- the report CSVs, the trained `model.pt`, and the captures

### Step 5. Read the results

```bash
cat results/summary.txt                                   # 17 passed, tests_rc=0 scenario_rc=0
python3 -c "import json; r=json.load(open('results/scenario/scenario_results.json')); \
print(r['train']['test']); l=r['live']; print(l['detected_attackers'], l['missed_attackers'], l['false_blocks'], l['time_to_block_s'])"
```

### Step 6. Run the same test in k3s (optional)

```bash
docker save p4ddos-5gdad-upf:test | sudo k3s ctr images import -
sudo mkdir -p /srv/p4ddos-results                         # hostPath used by k8s/job.yaml
sudo k3s kubectl apply -f k8s/job.yaml
sudo k3s kubectl -n p4-5gdad-test wait --for=condition=complete job/upf-5gdad-test --timeout=900s
cat /srv/p4ddos-results/summary.txt
```

Notes:
- The pod needs the `NET_ADMIN` capability to create its veth ports.
- The kubelet refuses new pods while the node reports `DiskPressure`.

To run the job again:

```bash
sudo k3s kubectl -n p4-5gdad-test delete job upf-5gdad-test
```

### Step 7. Measure latency and throughput (optional)

```bash
mkdir -p results_perf
docker run --rm --network none --cap-add NET_ADMIN -e MODE=perf -e OUT=/out -v $PWD/results_perf:/out p4ddos-5gdad-upf:test
cat results_perf/perf/perf_results.json
```

The test does the following:
- **Traffic:** uplink GTP-U from port 1, decapsulated to port 2, with the in-switch classifier empty.
- **Latency:** 2000 packets at 200 pps. Kernel timestamps are taken on both veths.
- **Throughput:** offered rates from 1 kpps upwards, 5 s each. Offered and delivered counts come from the veth counters.

### Step 8. Use your own traffic and interfaces

You can run the collector, training and detector outside the container, against any BMv2 switch running the program:

```bash
pip install torch numpy scapy                             # Python 3.10+
python3 cp/bmv2_ctl.py --config config/example_upf.json --thrift-port 9090
python3 traffic/gtpu_attacks.py --scenario gtpu_flood --sessions config/example_upf.json --count 100000 --out runs/a1 --iface IFACE
python3 -m upf5gdad.collector --csv runs/reports.csv --iface REPORT_IFACE        # or the UDP socket on 32766
python3 -m upf5gdad.train --csv runs/reports.csv --attackers runs/a1/attackers.json --out model.pt
python3 -m upf5gdad.collector --csv runs/live.csv --model model.pt --threshold 0.9 --k 2 --bmv2 9090
```

**Traffic scenarios:**
- `benign`
- `gtpu_flood`
- `teid_scan`
- `ue_spoof`
- `gtp_in_gtp`
- `echo_flood`
- `dl_flood`
- `dl_scan`

**Labels** come only from the generator's `attackers.json`, never from detector output.

## Results (2026-12-05, 10 runs each, paced traffic)

Traffic is sent on a fixed schedule (`tests/paced.py`): benign 30 pps and attack 100 pps per port over the whole 14 s live phase.

| | Docker | k3s |
|---|---|---|
| Functional tests | 17/17 in 10/10 runs | 17/17 in 10/10 runs |
| CNN F1 on the held-out test split | 0.9977 ± 0.0012 | 0.9974 ± 0.0015 |
| CNN precision / recall (mean) | 0.9955 / 1.0000 | 0.9950 / 0.9999 |
| Attackers blocked / missed / false blocks | 30 / 0 / 0 | 30 / 0 / 0 |
| Time from attack start to block: median | 1.965 s | 2.271 s |
| Time from attack start to block: min–max | 1.723–2.250 s | 1.118–2.761 s |
| Benign packets delivered | 6300/6300 (100%) | 6300/6300 (100%) |
| Attack packets delivered after the block | 0 | 0 |

One additional single Docker run, made before this campaign to check the image, blocked one benign UE (1 false block in 21 paced runs).

How to read these figures:
- **Time to block** is bounded below by the detector (k = 2 windows of 1 s; the first window can be partial, so the floor is just over 1 s).
- **The k3s pod** has a 4-CPU limit; that is a likely cause of its longer median, not verified.
- **Traffic** is synthetic, in a software switch. The figures are not a 5G testbed result.

## Citation

If you use this code, please cite:

```bibtex
@INPROCEEDINGS{10635995,
  author={Bakar, Rana Abu and Alhamed, Faris and Castoldi, Piero and Sgambelluri, Andrea and Olmos, Juan Jose Vegas and Cugini, Filippo and Paolucci, Francesco},
  booktitle={2024 IEEE 25th International Conference on High Performance Switching and Routing (HPSR)},
  title={5GDAD: A Deep Learning Approach for DDoS Attack Detection in 5G P4-based UPF},
  year={2024},
  volume={},
  number={},
  pages={185-190},
  keywords={6G mobile communication;Deep learning;5G mobile communication;Telecommunication traffic;Denial-of-service attack;Telemetry;Security;Network;DDoS;Detection;P4Lang;Telemetry;Traffic Analysis},
  doi={10.1109/HPSR62440.2024.10635995}}
```
