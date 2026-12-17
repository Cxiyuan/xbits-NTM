#!/bin/sh
# Prepare the runtime directories Suricata expects, then exec the engine.
set -eu

log_dir=/opt/xbits/suricata/var/log/suricata
run_dir=/opt/xbits/suricata/var/run
rule_dir=/opt/xbits/suricata/var/lib/suricata/rules
source_rules=/opt/xbits/suricata/etc/suricata/rules

mkdir -p "$log_dir" "$run_dir" "$rule_dir" 2>/dev/null || true

# The release image carries only the deterministic test rule by default.
# Production rule sets are mounted or installed by the deployment owner.
if [ ! -s "$rule_dir/suricata.rules" ] && [ -s "$source_rules/xbits-test.rules" ]; then
  cp "$source_rules/xbits-test.rules" "$rule_dir/suricata.rules" 2>/dev/null || true
fi

exec suricata "$@"
