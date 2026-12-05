#!/usr/bin/env bash
# Runs inside the test container / pod (needs NET_ADMIN): veth topology, BMv2, functional tests, 5GDAD closed loop.
# Ports: 1=N3 (h1), 2=N6 (h2), 3=report collector (h3, 198.51.100.254), 4=GTP-U signalling (h4). Results in $OUT.
set -u
cd "$(dirname "$0")/../.."
OUT=${OUT:-/out}; mkdir -p "$OUT"
JSON=/opt/upf/build/upf_ddos_guard.json
for i in 1 2 3 4; do
  ip link add s$i type veth peer name h$i
  for d in s$i h$i; do ip link set $d up; sysctl -qw net.ipv6.conf.$d.disable_ipv6=1 2>/dev/null; done
done
ip link set h3 address 02:00:00:00:00:fe
ip addr add 198.51.100.254/24 dev h3

start_switch() {
  simple_switch --thrift-port 9090 -i 1@s1 -i 2@s2 -i 3@s3 -i 4@s4 "$JSON" > "$OUT/simple_switch_$1.log" 2>&1 &
  SW=$!
  for _ in $(seq 50); do echo show_ports | simple_switch_CLI --thrift-port 9090 >/dev/null 2>&1 && return 0; sleep 0.2; done
  echo "simple_switch did not start"; return 1
}

if [ "${MODE:-}" = perf ]; then   # latency / throughput only (tests/perf/perf_sw.py)
  start_switch perf; python3 tests/perf/perf_sw.py --out "$OUT/perf" 2>&1 | tee "$OUT/perf.txt"; RC=${PIPESTATUS[0]}
  kill $SW; wait $SW 2>/dev/null; exit $RC
fi
echo "== $(date -u +%FT%TZ) functional tests" | tee "$OUT/summary.txt"
start_switch functional
python3 cp/bmv2_ctl.py --config config/bmv2_test.json | tee -a "$OUT/summary.txt"
python3 -m pytest -v -p no:cacheprovider tests/test_pipeline.py tests/bmv2/test_functional.py --junitxml "$OUT/tests.xml" 2>&1 | tee "$OUT/tests.txt"
RC_TESTS=${PIPESTATUS[0]}
kill $SW; wait $SW 2>/dev/null

echo "== $(date -u +%FT%TZ) 5GDAD closed loop" | tee -a "$OUT/summary.txt"
start_switch scenario
python3 tests/bmv2/scenario.py --out "$OUT/scenario" > "$OUT/scenario.txt" 2>&1
RC_SC=$?
kill $SW; wait $SW 2>/dev/null
echo "tests_rc=$RC_TESTS scenario_rc=$RC_SC" | tee -a "$OUT/summary.txt"
tail -3 "$OUT/tests.txt" | tee -a "$OUT/summary.txt"
[ $RC_TESTS = 0 ] && [ $RC_SC = 0 ]
