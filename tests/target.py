"""BMv2 target for the functional tests, the closed-loop scenario and the perf test.

THRIFT_PORT  simple_switch Thrift port (9090)
IFACES       host interfaces facing logical ports 1..4 (N3, N6, report collector, GTP-U signalling), default h1,h2,h3,h4"""
import copy
import os

TARGET = 'bmv2'
IFACES = os.environ.get('IFACES', 'h1,h2,h3,h4').split(',')
IF = {f'h{i + 1}': n for i, n in enumerate(IFACES)}


def remap(c):
    return copy.deepcopy(c)


def controller():
    from cp.bmv2_ctl import Bmv2Controller
    return Bmv2Controller(int(os.environ.get('THRIFT_PORT', 9090)))


def install(ctl, c):
    from cp.bmv2_ctl import commands
    ctl.run(commands(c))


def collector_args():
    return ['--bmv2', os.environ.get('THRIFT_PORT', '9090')]


def ctr_name():
    return 'UpfIngress.verdict_ctr'
