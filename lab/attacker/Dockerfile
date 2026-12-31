# The attacker of the lab, and the console that drives it (http://localhost:8090). Fixed scenarios against lab-01
# only: there is no field for an address or a command. Its networks are internal: nothing leaves the lab.

# The two tools of a trial (specification 010), each at a fixed version checked by hash. Only the checks that
# lab/attacker/checks/ names are kept: the image holds nothing else for them to run. To change a version, change the
# version and its hashes here and the version in the check sets, in the same commit.
FROM ubuntu:24.04 AS scanner
ARG TARGETARCH
ARG NUCLEI_VERSION=3.11.1
ARG NUCLEI_SHA256_AMD64=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6
ARG NUCLEI_SHA256_ARM64=8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07
ARG TEMPLATES_COMMIT=7d56adf81c64cc2473d828efbbf728b926667db1
ARG TEMPLATES_SHA256=82244bd870de39b12314f436568cda4c1a416e2063ca818c9b0876d8b54f978c
ARG GOTESTWAF_COMMIT=5daeba073823a57e79ba922beef0c2d92a8dd776
ARG GOTESTWAF_SHA256=09de65b11232f56b5dc6b570ba912b89d81ae5fd95511ba049b87f0a85c35265
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl unzip python3 \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /fetch
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) sum="$NUCLEI_SHA256_AMD64" ;; \
      arm64) sum="$NUCLEI_SHA256_ARM64" ;; \
      *) echo "no pinned scanner for $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o nuclei.zip "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${TARGETARCH}.zip"; \
    echo "$sum  nuclei.zip" | sha256sum -c -; \
    curl -fsSL -o templates.tar.gz "https://github.com/projectdiscovery/nuclei-templates/archive/${TEMPLATES_COMMIT}.tar.gz"; \
    echo "$TEMPLATES_SHA256  templates.tar.gz" | sha256sum -c -; \
    curl -fsSL -o gotestwaf.tar.gz "https://github.com/wallarm/gotestwaf/archive/${GOTESTWAF_COMMIT}.tar.gz"; \
    echo "$GOTESTWAF_SHA256  gotestwaf.tar.gz" | sha256sum -c -; \
    mkdir -p /out/bin templates gotestwaf; \
    unzip -q nuclei.zip nuclei -d /out/bin; \
    tar -xzf templates.tar.gz -C templates --strip-components=1; \
    tar -xzf gotestwaf.tar.gz -C gotestwaf --strip-components=1
COPY checks/ /fetch/checks/
COPY pick_checks.py checks.py sender.py /fetch/
RUN python3 /fetch/pick_checks.py /fetch/checks /fetch/templates /out/nuclei-templates /fetch/gotestwaf/testcases /out/gotestwaf/testcases \
 && cp /fetch/gotestwaf/config.yaml /out/gotestwaf/config.yaml

# The web-firewall tester publishes no binary: it is built from its source at the commit of its tag v0.5.11.
FROM golang:1.25-alpine AS tester
COPY --from=scanner /fetch/gotestwaf /src
WORKDIR /src
RUN go build -trimpath -ldflags "-X github.com/wallarm/gotestwaf/internal/version.Version=v0.5.11" -o /out/gotestwaf ./cmd/gotestwaf

FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive TZ=Europe/Rome
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-pip ca-certificates iptables nmap openssh-client sshpass iproute2 tzdata wireguard-tools iputils-ping \
 && rm -rf /var/lib/apt/lists/*

# The client for the optional Metasploit container (msfrpcd): the console drives Metasploit over RPC, it is not
# installed here. Small pure-Python package; Metasploit itself (~2 GB) lives in its own container, started on demand
# with  make lab-up-msf.  See lab/README.md.
RUN pip3 install --no-cache-dir --break-system-packages pymetasploit3==1.0.6

COPY --from=scanner /out/bin/nuclei /usr/local/bin/nuclei
COPY --from=tester /out/gotestwaf /usr/local/bin/gotestwaf
COPY --from=scanner /out/nuclei-templates /lab/nuclei-templates
COPY --from=scanner /out/gotestwaf /lab/gotestwaf

# The two tools of a trial run as this user, which the firewall of the container lets reach the loopback only
# (trial.py): whatever a tool tries, its requests leave through the forwarder or not at all.
RUN useradd --system --no-create-home --shell /usr/sbin/nologin trialtool

WORKDIR /lab
COPY entrypoint.sh console.py scenarios.py sender.py forwarder.py checks.py trials.py trial.py compare.py arming.py report.py ./
COPY checks/ checks/
COPY tests/ tests/
COPY static/ static/
RUN chmod +x entrypoint.sh
EXPOSE 8090
ENTRYPOINT ["/lab/entrypoint.sh"]
