#!/usr/bin/env bash
# Capture N seconds of the VM's serial console (run ON piper): bash console.sh <vmid> [seconds]
VMID="${1:?vmid}"; SECS="${2:-8}"
timeout "$SECS" socat -u "UNIX-CONNECT:/var/run/qemu-server/${VMID}.serial0" STDOUT || true
