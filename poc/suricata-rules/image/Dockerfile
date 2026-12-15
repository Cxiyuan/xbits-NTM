# Independent Suricata ruleset image. The engine image mounts the shared
# rules volume and loads current/xbits.rules through suricata-rules.yaml.
FROM python:3.12.8-slim-bookworm@sha256:8859bd6ca943079262c27e38b7119cdacede77c463139a15651dd340087a6cc9

ARG SOURCE_COMMIT=unknown
ARG RULESET_VERSION=unknown
ARG RULESET_SHA256=unknown

LABEL org.opencontainers.image.title="xbits Suricata rules" \
      org.opencontainers.image.description="Immutable ET Open threat-pool ruleset and hot-reload manager" \
      org.opencontainers.image.version="${RULESET_VERSION}" \
      org.opencontainers.image.revision="${SOURCE_COMMIT}" \
      io.xbits.ruleset.sha256="${RULESET_SHA256}"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /opt/xbits/suricata-rules

COPY runtime/ /opt/xbits/suricata-rules/
COPY ruleset/ /opt/xbits/suricata-rules/ruleset/

RUN find /opt/xbits/suricata-rules -type d -exec chmod 0555 {} + \
    && find /opt/xbits/suricata-rules -type f -exec chmod 0444 {} +

VOLUME ["/var/lib/xbits/suricata/rules"]

# The manager writes the shared rules volume and may need to reach the
# Suricata command socket owned by the engine container's service group.
ENTRYPOINT ["python3", "-B", "/opt/xbits/suricata-rules/rulesctl.py"]
CMD ["bootstrap", "--source", "/opt/xbits/suricata-rules/ruleset"]
