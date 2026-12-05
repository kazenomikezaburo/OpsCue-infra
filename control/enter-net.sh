#!/usr/bin/env bash
# Trusted launcher source only. This file is syntax-checked, NEVER run in this phase.
set -euo pipefail
if [[ "$#" -ne 7 ]]; then exit 64; fi
control=$1 inputs=$2 toolchain=$3 output=$4 info_fd=$5 boot_fd=$6 mode=$7
case "$mode" in normal|forced|file-violation|network-violation) ;; *) exit 64 ;; esac
if [[ "$(id -u)" -ne 0 ]]; then exit 77; fi
for root in "$control" "$inputs" "$toolchain" "$output"; do
  if [[ "$root" != /* || -L "$root" || ! -d "$root" ]]; then exit 72; fi
done
for fd in "$info_fd" "$boot_fd"; do
  if [[ ! "$fd" =~ ^[0-9]+$ ]]; then exit 64; fi
done
/usr/bin/ip link set dev lo up
if [[ "$mode" == network-violation ]]; then
  /usr/bin/ip link add forbidden0 type veth peer name forbidden1
  /usr/bin/ip address add 192.0.2.2/32 dev forbidden0
  /usr/bin/ip link set forbidden0 up
  /usr/bin/ip link set forbidden1 up
fi
extra=()
if [[ "$mode" == file-violation ]]; then
  extra=(--ro-bind "$control/control/nonsecret-canary.txt" /host-canary)
fi
# The outer trusted supervisor must create/chown only its own fresh output tree.
exec /usr/bin/bwrap --unshare-pid --unshare-ipc --unshare-uts --new-session --die-with-parent \
  --info-fd "$info_fd" --block-fd "$boot_fd" \
  --cap-drop ALL --cap-add CAP_SETUID --cap-add CAP_SETGID --cap-add CAP_SETPCAP --clearenv \
  --ro-bind /usr /usr --ro-bind /lib /lib --ro-bind /lib64 /lib64 \
  --symlink usr/bin /bin --symlink usr/sbin /sbin --dir /etc --ro-bind /etc/fonts /etc/fonts \
  --proc /proc --dev /dev --perms 1777 --tmpfs /tmp --dir /home \
  --ro-bind "$control" /control --ro-bind "$inputs" /work \
  --ro-bind "$toolchain/node_modules" /work/node_modules \
  --dir /runtime --ro-bind "$toolchain/node" /runtime/node \
  --ro-bind "$toolchain/browsers" /browsers --bind "$output" /output "${extra[@]}" \
  --chdir /work --setenv PATH /runtime:/usr/bin:/bin --setenv HOME /tmp --setenv TMPDIR /tmp \
  --setenv CI true --setenv PLAYWRIGHT_BROWSERS_PATH /browsers \
  --setenv CI_BROWSER_EVIDENCE /output/evidence \
  --setenv CONTROL_MODE "$mode" \
  /usr/bin/setpriv --reuid 65534 --regid 65534 --clear-groups --bounding-set=-all \
  --inh-caps=-all --ambient-caps=-all --no-new-privs -- \
  /usr/bin/bash /control/control/runtime.sh
