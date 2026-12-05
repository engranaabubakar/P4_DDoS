FROM p4lang/p4c:latest AS build
COPY p4 /src/p4
RUN mkdir -p /out && p4c --target bmv2 --arch v1model --std p4-16 -o /out \
      --p4runtime-files /out/upf.p4info.txtpb /src/p4/v1model/upf_ddos_guard.p4

FROM p4lang/behavioral-model:latest
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 tcpdump libpcap0.8 && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir torch --index-url https://download.pytorch.org/whl/cpu && \
    pip install --no-cache-dir numpy scapy pytest
COPY --from=build /out /opt/upf/build
COPY cp /opt/upf/cp
COPY upf5gdad /opt/upf/upf5gdad
COPY traffic /opt/upf/traffic
COPY tests /opt/upf/tests
COPY config /opt/upf/config
WORKDIR /opt/upf
ENTRYPOINT ["bash", "tests/bmv2/run_all.sh"]
