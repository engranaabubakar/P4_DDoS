"""Time-paced traffic schedule, identical on every target (BMv2 under Docker and k3s).

Benign packet i is sent at t0 + i * duration / nb; attack packet j at t0 + attack_at + j * (duration - attack_at) / na.
Packets go out through one AF_PACKET socket, so the offered rate does not depend on the speed of scapy or of the target.
The lag of every packet behind its due time is recorded, so a run in which the sender could not keep the schedule is visible.

Rates (packets per second per sending port, environment): SCEN_BENIGN_PPS (default 30), SCEN_ATTACK_PPS (default 100)."""
import os
import socket
import time

BENIGN_PPS = float(os.environ.get('SCEN_BENIGN_PPS', 30))
ATTACK_PPS = float(os.environ.get('SCEN_ATTACK_PPS', 100))


def counts(duration, attack_at):
    """(benign_n, attack_n) for one sending port over a phase."""
    return int(BENIGN_PPS * duration), int(ATTACK_PPS * (duration - attack_at))


def schedule(nb, na, duration, attack_at):
    ev = [(i * duration / nb, 0, i) for i in range(nb)] if nb else []
    if na:
        ev += [(attack_at + j * (duration - attack_at) / na, 1, j) for j in range(na)]
    return sorted(ev)


def send_paced(iface, benign, attack, duration, attack_at, t0):
    """benign / attack: lists of frames (bytes or scapy packets). Returns counts, first/last send time and lag statistics."""
    b = [bytes(p) for p in benign]; a = [bytes(p) for p in attack]
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind((iface, 0))
    lag = []; n = [0, 0]; t_first = None
    for t, k, i in schedule(len(b), len(a), duration, attack_at):
        due = t0 + t
        while True:
            d = due - time.time()
            if d <= 0:
                break
            time.sleep(d if d > 0.002 else 0)
        now = time.time(); lag.append(now - due); t_first = t_first or now
        s.send((b, a)[k][i]); n[k] += 1
    s.close(); lag.sort()
    q = lambda p: round(1000 * lag[min(len(lag) - 1, int(p * len(lag)))], 3) if lag else None
    return {'benign': n[0], 'attack': n[1], 'benign_pps': BENIGN_PPS, 'attack_pps': ATTACK_PPS, 't_first': t_first, 't_end': time.time(),
            'lag_ms': {'p50': q(0.5), 'p99': q(0.99), 'max': q(1.0)}}
