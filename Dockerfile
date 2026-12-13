# pwsync: LastPass <-> Bitwarden/Vaultwarden sync with a web GUI

# lastpass-cli built from source: Debian's 1.3.7 pins LastPass's old TLS keys and can no
# longer connect ("SSL peer certificate ... was not OK"). v1.6.x uses normal CA verification.
FROM debian:bookworm-slim AS lpass-build
ARG LPASS_VERSION=1.6.2
ARG LPASS_SHA256=68d10a43a59d5aa376dc08a5624ef3ee405e40191fc3558f4db4043e7d1f7939
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential cmake pkg-config ca-certificates curl \
      libcurl4-openssl-dev libssl-dev libxml2-dev bash-completion \
 && curl -fsSL -o /tmp/lpass.tar.gz "https://github.com/lastpass/lastpass-cli/archive/refs/tags/v${LPASS_VERSION}.tar.gz" \
 && echo "${LPASS_SHA256}  /tmp/lpass.tar.gz" | sha256sum -c - \
 && mkdir /src && tar xzf /tmp/lpass.tar.gz -C /src --strip-components=1 \
 && cmake -S /src -B /build -DCMAKE_BUILD_TYPE=Release \
 && cmake --build /build -j"$(nproc)" --target lpass \
 && install -m 755 /build/lpass /usr/local/bin/lpass

FROM python:3.12-slim-bookworm

ARG BW_VERSION=2026.11.2
ARG BW_SHA256=977bd4e52e0164285cd0567fc1767d5ce768eb325ca3cf6fde07ae0782f480c1

COPY --from=lpass-build /usr/local/bin/lpass /usr/local/bin/lpass
RUN apt-get update \
 && apt-get install -y --no-install-recommends libcurl4 libssl3 libxml2 ca-certificates curl unzip \
 && curl -fsSL -o /tmp/bw.zip "https://github.com/bitwarden/clients/releases/download/cli-v${BW_VERSION}/bw-bit-linux-${BW_VERSION}.zip" \
 && echo "${BW_SHA256}  /tmp/bw.zip" | sha256sum -c - \
 && unzip -q /tmp/bw.zip -d /usr/local/bin && chmod 755 /usr/local/bin/bw && rm /tmp/bw.zip \
 && apt-get purge -y curl unzip && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY pwsync ./pwsync

RUN useradd --uid 1000 --create-home --shell /usr/sbin/nologin pwsync \
 && mkdir /data && chown pwsync:pwsync /data
USER pwsync
ENV PWSYNC_DATA=/data PWSYNC_PORT=8080 PYTHONUNBUFFERED=1 BITWARDENCLI_CONNECTOR_DISABLE_UPDATE_CHECK=1
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=60s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8080/healthz')"
CMD ["python", "-m", "pwsync"]
