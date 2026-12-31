FROM python:3.13-slim
ARG HTTP_PROXY
ARG HTTPS_PROXY
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*
# Pinned amd64 tools and GeoIP database. Architecture or checksum mismatch fails explicitly.
RUN test "$(dpkg --print-architecture)" = amd64 && \
    curl --fail --location --retry 3 --max-time 180 -o /tmp/core.tgz https://github.com/SagerNet/sing-box/releases/download/v1.14.12/sing-box-1.14.12-linux-amd64.tar.gz && \
    echo '46c37c49897680f296d2af2b142ddc02fce6f9db139ffbf51b61389f6c22be2a  /tmp/core.tgz' | sha256sum -c - && \
    tar -xzf /tmp/core.tgz -C /tmp && \
    install -m 755 /tmp/sing-box-1.14.12-linux-amd64/sing-box /usr/local/bin/sing-box && \
    curl --fail --location --retry 3 --max-time 180 -o /tmp/converter.tgz https://github.com/rainbend/sing-box-subscribe-cli/releases/download/v1.0.4/sing-box-sub_v1.0.4_linux_amd64.tar.gz && \
    echo '4a1ffa6702bbed6e6d94265defbf610120a5e30ca397a78be1e7e0d4b819e04e  /tmp/converter.tgz' | sha256sum -c - && \
    tar -xzf /tmp/converter.tgz -C /tmp sing-box-sub && \
    install -m 755 /tmp/sing-box-sub /usr/local/bin/sing-box-sub && \
    curl --fail --location --retry 3 --max-time 180 -o /tmp/geoip.db https://github.com/SagerNet/sing-geoip/releases/download/20261112/geoip.db && \
    echo '0da32148f688ba65c0c6b2e2e0b1e6261802534819545d6fd2e3c8e71322825e  /tmp/geoip.db' | sha256sum -c - && \
    rm -rf /tmp/core.tgz /tmp/converter.tgz /tmp/sing-box-1.14.12-linux-amd64 /tmp/sing-box-sub && \
    sing-box version
WORKDIR /app
COPY requirements-server.txt /app/requirements-server.txt
RUN python3 -m venv /opt/server-venv && /opt/server-venv/bin/python -m pip install --no-cache-dir -r requirements-server.txt
ENV PATH="/opt/server-venv/bin:${PATH}"
COPY server/ /app/server/
RUN python3 -m server.geoip_build /tmp/geoip.db /app/server/data/geoip-foreign.srs /usr/local/bin/sing-box && \
    rm -f /tmp/geoip.db
EXPOSE 8787
CMD ["python3", "-m", "server"]
