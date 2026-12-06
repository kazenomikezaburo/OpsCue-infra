#!/usr/bin/env bash
# Trusted sealed launcher source. NEVER executed by static/synthetic CI.
set -euo pipefail
if [[ "$#" -ne 8 ]]; then exit 64; fi
control=$1 inputs=$2 toolchain=$3 output=$4 info_fd=$5 boot_fd=$6 mode=$7 args_fd=$8
case "$mode" in normal|forced|os-normal|os-forced|file-violation|network-violation) ;; *) exit 64 ;; esac
if [[ "$(id -u)" -ne 0 ]]; then exit 77; fi
for fd in "$info_fd" "$boot_fd" "$args_fd"; do
  if [[ ! "$fd" =~ ^[0-9]+$ || "$fd" -le 2 ]]; then exit 64; fi
done
# No mutable candidate/control/toolchain directory is mounted.
# Only the trusted supervisor's sealed NUL argument FD supplies read-only data FDs.
/usr/bin/ip link set dev lo up
if [[ "$mode" == network-violation ]]; then
  /usr/bin/ip link add forbidden0 type veth peer name forbidden1
  /usr/bin/ip link set forbidden0 up
  /usr/bin/ip link set forbidden1 up
fi
exec /usr/bin/bwrap --args "$args_fd" --info-fd "$info_fd" --block-fd "$boot_fd" \
  /usr/bin/setpriv --reuid 65534 --regid 65534 --clear-groups --bounding-set=-all \
  --inh-caps=-all --ambient-caps=-all --no-new-privs -- \
  /usr/bin/bash /control/control/runtime.sh
