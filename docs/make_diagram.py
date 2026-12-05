# Generates docs/architecture.drawio (export: drawio -x -f png -s 2 -o docs/architecture.png docs/architecture.drawio)
import os
from xml.sax.saxutils import escape
e = lambda s: escape(s, {'"': '&quot;'})
C = []; n = [1]
F = 'fontFamily=Helvetica;fontSize=13;html=1;whiteSpace=wrap;'
HW = F + 'rounded=1;arcSize=12;fillColor=#dae8fc;strokeColor=#3b5b8c;'
NEW = 'fillColor=#d5e8d4;strokeColor=#2e6b2e;strokeWidth=2;'
SW = F + 'rounded=1;arcSize=12;fillColor=#fff2cc;strokeColor=#9c7a1c;'
DROP = F + 'ellipse;fillColor=#f8cecc;strokeColor=#a33;fontSize=11;'
LANE = F + 'rounded=0;fillColor=none;dashed=1;dashPattern=6 4;strokeColor=#888;'
LBL = F + 'text;align=center;verticalAlign=middle;fontStyle=1;fontSize=12;fontColor=#444;horizontal=0;'
EXT = F + 'rounded=0;fillColor=#f5f5f5;strokeColor=#555;'
def box(t, x, y, w, h, st):
    n[0] += 1; i = f'c{n[0]}'
    C.append(f'<mxCell id="{i}" value="{e(t)}" style="{st}" vertex="1" parent="1"><mxGeometry x="{x}" y="{y}" width="{w}" height="{h}" as="geometry"/></mxCell>')
    return i
def arr(a, b, t='', st='', ctl=False, pts=()):
    n[0] += 1
    s = F + 'edgeStyle=orthogonalEdgeStyle;rounded=1;endArrow=block;endSize=6;fontSize=12;labelBackgroundColor=#ffffff;' + \
        ('dashed=1;strokeColor=#2e6b2e;fontColor=#2e6b2e;' if ctl else 'strokeWidth=1.5;') + st
    p = ('<Array as="points">' + ''.join(f'<mxPoint x="{x}" y="{y}"/>' for x, y in pts) + '</Array>') if pts else ''
    C.append(f'<mxCell id="c{n[0]}" value="{e(t)}" style="{s}" edge="1" parent="1" source="{a}" target="{b}"><mxGeometry relative="1" as="geometry">{p}</mxGeometry></mxCell>')
box('', 60, 20, 1080, 260, LANE); box('P4 UPF<br>(Tofino, line rate)', 25, 20, 30, 260, LBL)
box('', 60, 310, 1080, 150, LANE); box('DPU / server<br>(5GDAD)', 25, 310, 30, 150, LBL)
gnb = box('gNB<br>(N3, GTP-U)', 75, 60, 80, 60, EXT)
dn = box('Data network<br>(N6)', 75, 180, 80, 60, EXT)
g = box('GTP-U guards<br><font style="font-size:11px">sanity, TEID, echo</font>', 185, 55, 130, 70, HW + NEW)
bl = box('Blocklist<br><font style="font-size:11px">TEID / src / gNB</font>', 185, 175, 130, 70, HW + NEW)
pdr = box('PDR<br><font style="font-size:11px">TEID + UE IP</font>', 345, 115, 110, 70, HW)
qer = box('QER meter<br><font style="font-size:11px">per session</font>', 485, 115, 110, 70, HW)
feat = box('Window<br>counters', 625, 115, 100, 70, HW + NEW)
lut = box('LUT<br>classifier', 755, 115, 100, 70, HW + NEW)
far = box('FAR<br><font style="font-size:11px">decap / encap</font>', 885, 115, 110, 70, HW)
out = box('N6 / N3<br>out', 1035, 115, 80, 70, EXT)
d = box('drop', 510, 230, 60, 30, DROP)
gate = box('Report gate<br><font style="font-size:11px">1/flow/window, attacks capped</font>', 755, 210, 230, 50, HW + NEW)
col = box('Collector<br><font style="font-size:11px">UDP reports</font>', 885, 350, 120, 60, SW)
pre = box('Algorithm 2<br><font style="font-size:11px">window t, n pkts</font>', 715, 350, 130, 60, SW)
cnn = box('CNN<br><font style="font-size:11px">Table I</font>', 565, 350, 110, 60, SW)
ctl = box('Controller<br><font style="font-size:11px">bfrt gRPC</font>', 335, 350, 130, 60, SW)
arr(gnb, g); arr(dn, bl); arr(g, pdr, '', 'exitX=1;exitY=0.5;entryX=0;entryY=0.3;'); arr(bl, pdr, '', 'exitX=1;exitY=0.5;entryX=0;entryY=0.7;')
arr(pdr, qer, 'hit'); arr(qer, feat, 'green'); arr(feat, lut); arr(lut, far, 'benign'); arr(far, out)
arr(qer, d, 'red'); arr(pdr, d, 'miss / spoof', 'exitX=0.5;exitY=1;entryX=0;entryY=0.5;', pts=[(400, 245)])
arr(lut, gate, '', 'exitX=0.5;exitY=1;entryX=0;entryY=0.5;', pts=[(805, 235)])
arr(gate, col, '① mirror (truncated)', 'exitX=0.7;exitY=1;entryX=0.5;entryY=0;')
arr(col, pre); arr(pre, cnn); arr(cnn, ctl, '② k windows ≥ θ')
arr(ctl, bl, '③ block', 'exitX=0;exitY=0.5;entryX=0.5;entryY=1;', True, pts=[(250, 380)])
arr(ctl, lut, '④ LUT entries', 'exitX=0.8;exitY=0;entryX=0.3;entryY=1;', True, pts=[(439, 300), (785, 300)])
box('<span style="color:#2e6b2e"><b>green</b></span> = added beyond 5GDAD &nbsp;&nbsp; dashed = rule update', 640, 470, 500, 24, F + 'text;align=right;fontSize=11;fontColor=#444;')
xml = ('<mxfile host="drawio"><diagram name="5GDAD-UPF"><mxGraphModel grid="1" gridSize="10" page="1" pageWidth="1160" pageHeight="500"><root>'
       '<mxCell id="0"/><mxCell id="1" parent="0"/>' + ''.join(C) + '</root></mxGraphModel></diagram></mxfile>')
os.chdir(os.path.dirname(os.path.abspath(__file__)))
open('architecture.drawio', 'w').write(xml); print('cells', len(C))
