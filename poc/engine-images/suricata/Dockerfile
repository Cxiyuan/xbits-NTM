# syntax=docker/dockerfile:1.7
# xbits-suricata:8.0.8 release image. This Dockerfile is self-contained: it
# downloads the pinned upstream source inside the GitHub-hosted builder and
# verifies its SHA-256 before compiling.
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391 AS build

ARG VERSION=8.0.8
ARG REVISION=89d2ac5e371873c32c8acbd7a02170a99c39bb0c
ARG SOURCE_SHA256=bb56bbaeb4da81b4c90e61148f93b789ea924412207388bc9cba0a7ac6a24a8f
ARG SOURCE_URL=https://www.openinfosecfoundation.org/download/suricata-8.0.8.tar.gz

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates curl gcc make pkg-config bison flex rustc cargo \
      libpcap-dev libyaml-dev zlib1g-dev liblz4-dev libjansson-dev \
      libmagic-dev libpcre2-dev libnetfilter-queue-dev libnfnetlink-dev \
      file binutils \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src
RUN set -eux; \
    curl --fail --location --retry 5 --retry-all-errors \
      --output suricata.tar.gz "${SOURCE_URL}"; \
    echo "${SOURCE_SHA256}  suricata.tar.gz" | sha256sum -c -; \
    tar -xzf suricata.tar.gz; \
    test -d "/src/suricata-${VERSION}"

WORKDIR /src/suricata-8.0.8
RUN CFLAGS="-O2 -g0" ./configure \
      --prefix=/opt/xbits/suricata \
      --sysconfdir=/opt/xbits/suricata/etc \
      --localstatedir=/opt/xbits/suricata/var \
      --disable-gccmarch-native \
      --enable-nfqueue \
 && make -j"$(nproc)" \
 && make install \
 && mkdir -p \
      /opt/xbits/suricata/etc/suricata \
      /opt/xbits/suricata/var/log/suricata \
      /opt/xbits/suricata/var/run \
      /opt/xbits/suricata/var/lib/suricata/rules \
 && cp -a suricata.yaml /opt/xbits/suricata/etc/suricata/suricata.yaml \
 && if [ -d etc ]; then cp -a etc/. /opt/xbits/suricata/etc/suricata/; fi \
 && for extra in classification.config reference.config threshold.config update.yaml; do \
      if [ -e "$extra" ]; then cp -a "$extra" /opt/xbits/suricata/etc/suricata/; fi; \
    done \
 && if [ -d rules ]; then cp -a rules /opt/xbits/suricata/etc/suricata/rules; fi \
 && strip --strip-unneeded /opt/xbits/suricata/bin/suricata \
 && v="$(/opt/xbits/suricata/bin/suricata -V 2>&1 || true)"; \
    echo "$v"; echo "$v" | grep -Fq "version ${VERSION}"

FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391 AS runtime

ARG VERSION=8.0.8
ARG REVISION=89d2ac5e371873c32c8acbd7a02170a99c39bb0c
ARG SOURCE_SHA256=bb56bbaeb4da81b4c90e61148f93b789ea924412207388bc9cba0a7ac6a24a8f
ARG SOURCE_URL=https://www.openinfosecfoundation.org/download/suricata-8.0.8.tar.gz
ARG BUILT_AT=unknown

LABEL org.opencontainers.image.title="xbits-suricata" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.created="${BUILT_AT}" \
      org.opencontainers.image.source.url="${SOURCE_URL}" \
      org.opencontainers.image.source.sha256="${SOURCE_SHA256}" \
      org.xbits.image.role="runtime-engine" \
      org.xbits.image.stage="final" \
      org.xbits.image.delivery_eligible="true" \
      org.xbits.rules.policy="test-only-default"

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      libpcap0.8t64 libyaml-0-2 zlib1g liblz4-1 libjansson4 libmagic1t64 \
      libpcre2-8-0 libnetfilter-queue1 libnfnetlink0 ca-certificates util-linux \
 && rm -rf /var/lib/apt/lists/* \
 && getent group xbits-io-suricata >/dev/null || groupadd --system xbits-io-suricata; \
    getent group xbits >/dev/null || groupadd --system xbits

COPY --from=build /opt/xbits/suricata /opt/xbits/suricata
COPY poc/engine-images/suricata/entrypoint-suricata.sh /usr/local/bin/xbits-entrypoint
COPY poc/engine-images/suricata/xbits-test.rules /opt/xbits/suricata/etc/suricata/rules/xbits-test.rules
COPY poc/capture-gateway/deploy/suricata.yaml /opt/xbits/suricata/etc/suricata/deploy-validation.yaml
COPY poc/capture-gateway/deploy/xbits-healthcheck-suricata.sh /usr/local/bin/xbits-healthcheck-suricata
COPY poc/engine-images/README.xbits /README.xbits

RUN set -eux; \
    chmod 0755 /usr/local/bin/xbits-entrypoint /usr/local/bin/xbits-healthcheck-suricata; \
    ln -sfn /opt/xbits/suricata/bin/suricata /usr/local/bin/suricata; \
    ln -sfn /opt/xbits/suricata/etc/suricata/suricata.yaml /opt/xbits/suricata/etc/suricata.yaml; \
    mkdir -p /opt/xbits/suricata/var/log/suricata \
      /opt/xbits/suricata/var/run /opt/xbits/suricata/var/lib/suricata/rules; \
    cp /opt/xbits/suricata/etc/suricata/rules/xbits-test.rules \
      /opt/xbits/suricata/var/lib/suricata/rules/suricata.rules; \
    test -s /opt/xbits/suricata/var/lib/suricata/rules/suricata.rules; \
    suricata -V 2>&1 | grep -Fq "version ${VERSION}"; \
    mkdir -p /run/xbits/suricata-logs; \
    suricata -T -c /opt/xbits/suricata/etc/suricata/deploy-validation.yaml -l /tmp >/tmp/suricata-config-test.log 2>&1; \
    grep -Fq "Configuration provided was successfully loaded" /tmp/suricata-config-test.log; \
    rm -f /opt/xbits/suricata/etc/suricata/deploy-validation.yaml /tmp/suricata-config-test.log; \
    getent group xbits-io-suricata >/dev/null; getent group xbits >/dev/null

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["/bin/sh", "/usr/local/bin/xbits-healthcheck-suricata"]

ENTRYPOINT ["/usr/local/bin/xbits-entrypoint"]
