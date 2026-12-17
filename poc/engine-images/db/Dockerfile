# syntax=docker/dockerfile:1
# Final xbits database protocol image. The build is performed only by GitHub
# Actions and is published as a digest-bound OCI delivery artifact.

ARG UBUNTU_IMAGE=ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391

FROM ${UBUNTU_IMAGE} AS zeek-build
ARG ZEEK_VERSION=9.0.2
ARG ZEEK_SOURCE_SHA256=6436585307912d539ebc57b6bc78e579bc8c5bbed189b56c87ad8f24010a316a
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      bison build-essential ca-certificates cmake curl file flex libfl-dev \
      libcurl4-openssl-dev libdbus-1-dev libkrb5-dev libmaxminddb-dev \
      libncurses-dev libpcap-dev libssl-dev libzmq3-dev python3 python3-dev \
      swig zlib1g-dev \
 && rm -rf /var/lib/apt/lists/*
ADD --checksum=sha256:6436585307912d539ebc57b6bc78e579bc8c5bbed189b56c87ad8f24010a316a \
    https://github.com/zeek/zeek/releases/download/v9.0.2/zeek-9.0.2.tar.gz /tmp/zeek.tar.gz
RUN set -eux; \
    mkdir -p /tmp/zeek-src; \
    tar -xzf /tmp/zeek.tar.gz -C /tmp/zeek-src --strip-components=1; \
    test "$(tr -d '[:space:]' </tmp/zeek-src/VERSION)" = "${ZEEK_VERSION}"; \
    cd /tmp/zeek-src; \
    CFLAGS="-O2 -g0" CXXFLAGS="-O2 -g0" ./configure \
      --prefix=/opt/xbits/zeek \
      --disable-broker-tests \
      --disable-python \
      --disable-btest; \
    make -j"$(nproc)"; \
    make install

FROM ${UBUNTU_IMAGE} AS plugin-build
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      binutils cmake file g++ gcc libdbus-1-dev libkrb5-dev \
      libmaxminddb-dev libpcap-dev libssl-dev libzmq3-dev make python3 zlib1g-dev \
 && rm -rf /var/lib/apt/lists/*
COPY --from=zeek-build /opt/xbits/zeek /opt/xbits/zeek
COPY poc/zeek-plugin-xbits-db /src/xbits-db
COPY poc/zeek-plugin-xbits-logwriter /src/xbits-logwriter
RUN set -eux; \
    test "$(/opt/xbits/zeek/bin/zeek-config --version)" = "9.0.2"; \
    cmake -S /src/xbits-db -B /tmp/xbits-db-build \
      -DZEEK_ROOT=/opt/xbits/zeek -DCMAKE_BUILD_TYPE=Release; \
    cmake --build /tmp/xbits-db-build --parallel "$(nproc)"; \
    DESTDIR=/tmp/xbits-db-install cmake --install /tmp/xbits-db-build; \
    db_marker="$(find /tmp/xbits-db-install -name __zeek_plugin__ -print -quit)"; \
    test -n "$db_marker"; \
    db_dir="$(dirname "$db_marker")"; \
    test -d "$db_dir"; \
    cp -a "$db_dir" /tmp/xbits-db-plugin; \
    cmake -S /src/xbits-logwriter -B /tmp/xbits-logwriter-build \
      -DZEEK_ROOT=/opt/xbits/zeek -DCMAKE_BUILD_TYPE=Release; \
    cmake --build /tmp/xbits-logwriter-build --parallel "$(nproc)"; \
    DESTDIR=/tmp/xbits-logwriter-install cmake --install /tmp/xbits-logwriter-build; \
    writer_marker="$(find /tmp/xbits-logwriter-install -name __zeek_plugin__ -print -quit)"; \
    test -n "$writer_marker"; \
    writer_dir="$(dirname "$writer_marker")"; \
    test -d "$writer_dir"; \
    cp -a "$writer_dir" /tmp/xbits-logwriter-plugin; \
    find /tmp/xbits-db-plugin /tmp/xbits-logwriter-plugin -type f -printf '%p\n' | LC_ALL=C sort

FROM ${UBUNTU_IMAGE} AS runtime
ARG ZEEK_VERSION=9.0.2
ARG ZEEK_SOURCE_SHA256=6436585307912d539ebc57b6bc78e579bc8c5bbed189b56c87ad8f24010a316a
ARG XBITS_SOURCE_COMMIT=unknown
ARG XBITS_SOURCE_TREE=unknown
ARG XBITS_BUILT_AT=unknown
ARG XBITS_PLUGIN_VERSION=0.1.0
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates libdbus-1-3 libkrb5-3 libmaxminddb0 libpcap0.8t64 \
      libssl3t64 libstdc++6 libzmq5 python3 zlib1g \
 && rm -rf /var/lib/apt/lists/*
RUN set -eux; \
    getent group xbits-io-zeek >/dev/null || groupadd --system xbits-io-zeek; \
    getent group xbits >/dev/null || groupadd --system xbits; \
    mkdir -p /opt/zeek/logs
COPY --from=zeek-build /opt/xbits/zeek /opt/xbits/zeek
COPY --from=plugin-build /tmp/xbits-db-plugin /opt/xbits/zeek/lib/zeek/plugins/xbits-db
COPY --from=plugin-build /tmp/xbits-logwriter-plugin /opt/xbits/zeek/lib/zeek/plugins/xbits-logwriter
COPY poc/zeek-site /opt/xbits/zeek/xbits-site
RUN set -eux; \
    cp -a /opt/xbits/zeek/xbits-site/share/zeek/. /opt/xbits/zeek/share/zeek/; \
    mkdir -p /opt/xbits/zeek/share/zeek/site; \
    cp -a /opt/xbits/zeek/xbits-site/site/. /opt/xbits/zeek/share/zeek/site/; \
    ln -sfn /opt/xbits/zeek/share/zeek/site /opt/xbits/zeek/site; \
    ln -sfn /opt/xbits/zeek/bin/zeek /usr/local/bin/zeek; \
    printf '#!/bin/sh\nmkdir -p /opt/zeek/logs 2>/dev/null || true\nexec zeek "$@"\n' \
      >/usr/local/bin/xbits-entrypoint; \
    chmod 0755 /usr/local/bin/xbits-entrypoint; \
    test -f /opt/xbits/zeek/lib/zeek/plugins/xbits-db/__zeek_plugin__; \
    test -f /opt/xbits/zeek/lib/zeek/plugins/xbits-logwriter/__zeek_plugin__; \
    find /opt/xbits/zeek/lib/zeek/plugins/xbits-db -type f -name '*.so' | grep -q .; \
    find /opt/xbits/zeek/lib/zeek/plugins/xbits-logwriter -type f -name '*.so' | grep -q .
ENV PATH=/opt/xbits/zeek/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    ZEEK_PLUGIN_PATH=/opt/xbits/zeek/lib/zeek/plugins \
    LD_LIBRARY_PATH=/opt/xbits/zeek/lib
LABEL org.opencontainers.image.title="xbits-zeek-db" \
      org.opencontainers.image.version="${XBITS_PLUGIN_VERSION}" \
      org.opencontainers.image.revision="${XBITS_SOURCE_COMMIT}" \
      org.opencontainers.image.created="${XBITS_BUILT_AT}" \
      org.xbits.source.tree="${XBITS_SOURCE_TREE}" \
      org.xbits.zeek.version="${ZEEK_VERSION}" \
      org.xbits.zeek.source.sha256="${ZEEK_SOURCE_SHA256}" \
      org.xbits.image.role="database-analyzer" \
      org.xbits.image.stage="final" \
      org.xbits.image.delivery_eligible="true" \
      org.xbits.image.protocols="postgresql,mysql,redis,mssql,oracle" \
      org.xbits.image.capture_logs="xbits_db_postgresql,xbits_db_mysql,xbits_db_redis,xbits_db_mssql,xbits_db_oracle"
# Stream registration happens in zeek_init at priority 5. Keep the probe in
# the latest init handler used by the repository contract test so assertions
# observe initialized state rather than the top-level scope.
RUN --network=none set -eux; \
    test "$(zeek -v 2>&1)" = "zeek version ${ZEEK_VERSION}"; \
    test "$(zeek-config --version)" = "${ZEEK_VERSION}"; \
    zeek -N 2>&1 | grep -q '^Xbits::DB '; \
    zeek -N 2>&1 | grep -q '^Xbits::LogWriter '; \
    zeek -e 'event zeek_init() &priority=-20 { assert XbitsDB::engine_id == ""; assert XbitsDB::capture_scope_id == ""; assert XbitsDB::LOG_POSTGRESQL in Log::active_streams; assert XbitsDB::LOG_MYSQL in Log::active_streams; assert XbitsDB::LOG_REDIS in Log::active_streams; assert XbitsDB::LOG_MSSQL in Log::active_streams; assert XbitsDB::LOG_ORACLE in Log::active_streams; assert PostgreSQL::LOG !in Log::active_streams; assert mysql::LOG !in Log::active_streams; assert Redis::LOG !in Log::active_streams; print "xbits-db-container-contract: PASS"; }' \
      | grep -q 'xbits-db-container-contract: PASS'; \
    test "$(zeek -e 'print Log::default_writer;')" = "Log::WRITER_XBITSLOGWRITER"; \
    if zeek -e 'print Notice::Info;' >/tmp/notice.out 2>&1; then \
      echo 'notice framework unexpectedly loaded'; cat /tmp/notice.out; exit 1; \
    fi
WORKDIR /opt/zeek/logs
ENTRYPOINT ["/usr/local/bin/xbits-entrypoint"]
