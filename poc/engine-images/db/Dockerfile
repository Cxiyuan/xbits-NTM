# syntax=docker/dockerfile:1.7
# xbits-zeek:9.0.2 release image. Zeek, the first-party log writer, and the
# database protocol plugin are compiled from pinned inputs without a pre-existing
# local base image. The DB-plugin release workflow builds this same definition
# so one immutable image ID can serve both ZEEK_IMAGE and DB_PLUGIN_IMAGE.
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391 AS zeek-build

ARG VERSION=9.0.2
ARG REVISION=98e0626d6dd9cc2169adce66628d49f88e523cc5
ARG SOURCE_SHA256=6436585307912d539ebc57b6bc78e579bc8c5bbed189b56c87ad8f24010a316a
ARG SOURCE_URL=https://github.com/zeek/zeek/releases/download/v9.0.2/zeek-9.0.2.tar.gz

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates curl gcc g++ make cmake bison flex libfl-dev swig \
      python3 python3-dev libpcap-dev libssl-dev zlib1g-dev libzmq3-dev \
      libmaxminddb-dev libkrb5-dev libreadline-dev git file binutils \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src
RUN set -eux; \
    curl --fail --location --retry 5 --retry-all-errors \
      --output zeek.tar.gz "${SOURCE_URL}"; \
    echo "${SOURCE_SHA256}  zeek.tar.gz" | sha256sum -c -; \
    test "$(stat -c %s zeek.tar.gz)" = 101218327; \
    tar -xzf zeek.tar.gz; \
    test "$(tr -d '[:space:]' < /src/zeek-9.0.2/VERSION)" = "${VERSION}"

WORKDIR /src/zeek-9.0.2
RUN CFLAGS="-O2 -g0" CXXFLAGS="-O2 -g0" ./configure \
      --prefix=/opt/xbits/zeek \
      --disable-broker-tests \
      --disable-python \
      --disable-btest \
 && make -j"$(nproc)" \
 && make install \
 && strip --strip-unneeded /opt/xbits/zeek/bin/zeek \
 && /opt/xbits/zeek/bin/zeek -v 2>&1 | grep -Fq "version ${VERSION}" \
 && test "$(/opt/xbits/zeek/bin/zeek-config --version)" = "${VERSION}"

FROM zeek-build AS plugin-build

ARG VERSION=9.0.2
COPY poc/zeek-plugin-xbits-logwriter /src/zeek-plugin
COPY poc/zeek-plugin-xbits-db /src/xbits-db
RUN set -eux; \
    test "$(/opt/xbits/zeek/bin/zeek-config --version)" = "${VERSION}"; \
    cmake -S /src/zeek-plugin -B /tmp/plugin-build \
      -DZEEK_ROOT=/opt/xbits/zeek -DCMAKE_BUILD_TYPE=RelWithDebInfo; \
    cmake --build /tmp/plugin-build -j"$(nproc)"; \
    DESTDIR=/tmp/xbits-logwriter-install cmake --install /tmp/plugin-build; \
    writer_marker="$(find /tmp/xbits-logwriter-install -name __zeek_plugin__ -print -quit)"; \
    test -n "$writer_marker"; \
    writer_dir="$(dirname "$writer_marker")"; \
    rm -rf /opt/xbits/zeek/lib/zeek/plugins/xbits-logwriter; \
    cp -a "$writer_dir" /opt/xbits/zeek/lib/zeek/plugins/xbits-logwriter; \
    test -f /opt/xbits/zeek/lib/zeek/plugins/xbits-logwriter/scripts/__load__.zeek; \
    grep -q 'Log::WRITER_XBITSLOGWRITER' \
      /opt/xbits/zeek/lib/zeek/plugins/xbits-logwriter/scripts/__load__.zeek; \
    cmake -S /src/xbits-db -B /tmp/xbits-db-build \
      -DZEEK_ROOT=/opt/xbits/zeek -DCMAKE_BUILD_TYPE=Release; \
    cmake --build /tmp/xbits-db-build --parallel "$(nproc)"; \
    DESTDIR=/tmp/xbits-db-install cmake --install /tmp/xbits-db-build; \
    db_marker="$(find /tmp/xbits-db-install -name __zeek_plugin__ -print -quit)"; \
    test -n "$db_marker"; \
    db_dir="$(dirname "$db_marker")"; \
    cp -a "$db_dir" /opt/xbits/zeek/lib/zeek/plugins/xbits-db; \
    ls -l /opt/xbits/zeek/lib/zeek/plugins/xbits-logwriter \
      /opt/xbits/zeek/lib/zeek/plugins/xbits-logwriter/lib \
      /opt/xbits/zeek/lib/zeek/plugins/xbits-db

FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391 AS runtime

ARG VERSION=9.0.2
ARG REVISION=98e0626d6dd9cc2169adce66628d49f88e523cc5
ARG SOURCE_SHA256=6436585307912d539ebc57b6bc78e579bc8c5bbed189b56c87ad8f24010a316a
ARG SOURCE_URL=https://github.com/zeek/zeek/releases/download/v9.0.2/zeek-9.0.2.tar.gz
ARG BUILT_AT=unknown
ARG PLUGIN_VERSION=0.1.0

LABEL org.opencontainers.image.title="xbits-zeek" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.created="${BUILT_AT}" \
      org.opencontainers.image.source.url="${SOURCE_URL}" \
      org.opencontainers.image.source.sha256="${SOURCE_SHA256}" \
      org.xbits.image.role="runtime-engine" \
      org.xbits.image.stage="final" \
      org.xbits.image.delivery_eligible="true" \
      org.xbits.image.protocols="postgresql,mysql,redis,mssql,oracle" \
      org.xbits.image.capture_logs="xbits_db_postgresql,xbits_db_mysql,xbits_db_redis,xbits_db_mssql,xbits_db_oracle" \
      org.xbits.zeek.plugin="xbits-logwriter" \
      org.xbits.zeek.plugin.version="${PLUGIN_VERSION}" \
      org.xbits.zeek.site.frozen="poc/zeek-site" \
      org.xbits.rules.policy="test-only-default"

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      libpcap0.8t64 libssl3t64 zlib1g libzmq5 python3 ca-certificates \
      libmaxminddb0 libkrb5-3 libdbus-1-3 libstdc++6 util-linux \
 && rm -rf /var/lib/apt/lists/* \
 && getent group xbits-io-zeek >/dev/null || groupadd --system xbits-io-zeek; \
    getent group xbits >/dev/null || groupadd --system xbits

COPY --from=plugin-build /opt/xbits/zeek /opt/xbits/zeek
ENV PATH=/opt/xbits/zeek/bin:$PATH \
    ZEEK_PLUGIN_PATH=/opt/xbits/zeek/lib/zeek/plugins \
    LD_LIBRARY_PATH=/opt/xbits/zeek/lib
RUN ln -sfn /opt/xbits/zeek/bin/zeek /usr/local/bin/zeek \
 && mkdir -p /opt/zeek/logs \
 && printf '#!/bin/sh\nmkdir -p /opt/zeek/logs 2>/dev/null || true\nexec zeek "$@"\n' \
      > /usr/local/bin/xbits-entrypoint \
 && chmod 0755 /usr/local/bin/xbits-entrypoint

COPY poc/zeek-site /opt/xbits/zeek/xbits-site
RUN set -eux; \
    cp -a /opt/xbits/zeek/xbits-site/share/zeek/. /opt/xbits/zeek/share/zeek/; \
    mkdir -p /opt/xbits/zeek/share/zeek/site; \
    cp -a /opt/xbits/zeek/xbits-site/site/. /opt/xbits/zeek/share/zeek/site/; \
    ln -sfn /opt/xbits/zeek/share/zeek/site /opt/xbits/zeek/site; \
    test -f /opt/xbits/zeek/share/zeek/site/local.zeek; \
    test -f /opt/xbits/zeek/share/zeek/site/xbits-weird-only.zeek; \
    test -f /opt/xbits/zeek/share/zeek/site/xbits-http-structured.zeek; \
    test -f /opt/xbits/zeek/share/zeek/site/xbits-http-raw.zeek; \
    test -f /opt/xbits/zeek/share/zeek/site/xbits-capture-loss.zeek; \
    grep -q '\$path="capture_loss"' /opt/xbits/zeek/share/zeek/site/xbits-capture-loss.zeek; \
    grep -q 'protocol: string &log' /opt/xbits/zeek/share/zeek/site/xbits-weird-only.zeek; \
    test -f /opt/xbits/zeek/share/zeek/base/protocols/http/main.zeek; \
    grep -q '^@load site/local\.zeek$' /opt/xbits/zeek/share/zeek/base/init-default.zeek; \
    ! grep -q 'Log::write(HTTP::LOG' /opt/xbits/zeek/share/zeek/base/protocols/http/main.zeek; \
    ! grep -q 'Log::create_stream(HTTP::LOG' /opt/xbits/zeek/share/zeek/base/protocols/http/main.zeek

RUN --network=none set -eux; \
    v=$(zeek -v 2>&1); echo "$v"; echo "$v" | grep -q 'version 9\.0\.2'; \
    test "$(zeek-config --version)" = "9.0.2"; \
    n=$(find /opt/xbits/zeek/share/zeek -type f -name '*.zeek' | wc -l); \
    echo "share/zeek .zeek script count: $n (upstream 719 + 4 added xbits site scripts; local.zeek overwritten)"; \
    test "$n" -eq 723; \
    out=$(zeek -e 'print "ok";'); echo "zeek -e output: $out"; test "$out" = "ok"; \
    zeek -N 2>&1 | grep -q '^Xbits::LogWriter '; \
    zeek -N 2>&1 | grep -q '^Xbits::DB '; \
    zeek -e 'event zeek_init() &priority=-20 { assert XbitsDB::LOG_POSTGRESQL in Log::active_streams; assert XbitsDB::LOG_MYSQL in Log::active_streams; assert XbitsDB::LOG_REDIS in Log::active_streams; assert XbitsDB::LOG_MSSQL in Log::active_streams; assert XbitsDB::LOG_ORACLE in Log::active_streams; assert PostgreSQL::LOG !in Log::active_streams; assert mysql::LOG !in Log::active_streams; assert Redis::LOG !in Log::active_streams; print "xbits-db-container-contract: PASS"; }' \
      | grep -q 'xbits-db-container-contract: PASS'; \
    w=$(zeek -e 'print Log::default_writer;'); echo "default_writer: $w"; \
    test "$w" = "Log::WRITER_XBITSLOGWRITER"; \
    salt=$(zeek -e 'print digest_salt;'); echo "default startup digest_salt: $salt"; \
    test "$salt" = "xbits-zeek-902-batch1-site"; \
    wmax=$(zeek -e 'print XbitsWeird::max_name_bytes_after_escape;'); \
    echo "default startup XbitsWeird::max_name_bytes_after_escape: $wmax"; \
    test "$wmax" = "128"; \
    http_stream=$(zeek -e 'print HTTP::LOG in Log::active_streams;'); \
    echo "default http log stream registered: $http_stream"; \
    test "$http_stream" = "F"; \
    if zeek -e 'print Notice::Info;' >/tmp/notice.out 2>&1; then \
      echo "notice framework unexpectedly loaded"; exit 1; \
    fi; \
    echo "notice symbol absent at runtime"; \
    ! grep -nE 'misc/capture-loss|frameworks/software/vulnerable|protocols/.*/detect|@load-sigs .*detect' \
      /opt/xbits/zeek/share/zeek/site/local.zeek; \
    test -f /opt/xbits/zeek/lib/zeek/plugins/xbits-logwriter/__zeek_plugin__; \
    test -f /opt/xbits/zeek/lib/zeek/plugins/xbits-logwriter/scripts/__load__.zeek; \
    test -f /opt/xbits/zeek/lib/zeek/plugins/xbits-logwriter/lib/xbits-logwriter.linux-x86_64.so; \
    test -f /opt/xbits/zeek/lib/zeek/plugins/xbits-db/__zeek_plugin__; \
    find /opt/xbits/zeek/lib/zeek/plugins/xbits-db -type f -name '*.so' | grep -q .; \
    ! grep -RnE 'base/frameworks/notice|Notice::|notice\.log|NOTICE\(' \
      /opt/xbits/zeek/share/zeek/site; \
    ! grep -RnE 'base/frameworks/notice|Notice::|notice\.log|NOTICE\(' \
      /opt/xbits/zeek/xbits-site/site /opt/xbits/zeek/xbits-site/share; \
    ! grep -RnE 'base/frameworks/notice|Notice::|notice\.log|NOTICE\(' \
      /opt/xbits/zeek/share/zeek/base --exclude-dir=notice; \
    getent group xbits-io-zeek >/dev/null; getent group xbits >/dev/null; \
    python3 - <<'PY'
import hashlib, json, pathlib, sys
root = pathlib.Path("/opt/xbits/zeek/xbits-site")
site_installed = pathlib.Path("/opt/xbits/zeek/share/zeek/site")
doc = json.loads((root / "script-sha256.json").read_text())
required = {
    "site/local.zeek", "site/xbits-weird-only.zeek",
    "site/xbits-http-structured.zeek", "site/xbits-http-raw.zeek",
    "share/zeek/base/init-default.zeek",
    "share/zeek/base/protocols/http/main.zeek",
}
paths = {e["path"] for e in doc["scripts"]}
missing = sorted(required - paths)
if missing:
    print("script-sha256 manifest missing required scripts:", missing)
    sys.exit(1)
verified = 0
for entry in doc["scripts"]:
    p = root / entry["path"]
    data = p.read_bytes()
    h = hashlib.sha256(data).hexdigest()
    if h != entry["sha256"] or len(data) != entry["bytes"]:
        print("script sha mismatch:", entry["path"], h, entry["sha256"])
        sys.exit(1)
    if entry["path"].startswith("site/"):
        ip = site_installed / pathlib.Path(entry["path"]).name
    elif entry["path"].startswith("share/zeek/"):
        ip = pathlib.Path("/opt/xbits/zeek") / entry["path"]
    else:
        print("unexpected manifest path:", entry["path"])
        sys.exit(1)
    idata = ip.read_bytes()
    ih = hashlib.sha256(idata).hexdigest()
    if ih != entry["sha256"] or len(idata) != entry["bytes"]:
        print("installed script sha mismatch:", ip, ih, entry["sha256"])
        sys.exit(1)
    verified += 1
print("script-sha256 verified:", verified, "manifest entries; installed site+base closure verified")
PY

WORKDIR /opt/zeek/logs
COPY poc/capture-gateway/deploy/xbits-healthcheck-status-socket.sh /usr/local/bin/xbits-healthcheck-status-socket
RUN chmod 0755 /usr/local/bin/xbits-healthcheck-status-socket \
 && /bin/sh -n /usr/local/bin/xbits-healthcheck-status-socket

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["/bin/sh", "/usr/local/bin/xbits-healthcheck-status-socket"]

ENTRYPOINT ["/usr/local/bin/xbits-entrypoint"]
