#!/usr/bin/env bash
# Run the whole load test suite on one machine.
#
# Saves each run's JSON in `results/<machine>/`, from which the README's
# tables are printed (`python -m leastward_load.report`).
#
# Implementation details:
#     - core level: every case at 1 to 24 threads, idle and next to one busy
#       process per logical CPU (the hand-written cases: their verification,
#       which refuses them); then the compiled cases under CPU quotas of
#       100 % and 50 % of a CPU (systemd-run, the CFS quota of containers).
#     - service level: the gateway pinned to CPU 0 and its hyper-thread
#       sibling left idle, the driver and the upstream on the other cores;
#       light clients alone at rising rates (with the gateway's token cache,
#       then without it at 160 to 400 per second), then next to clients holding a
#       hand-written block, next to one heavy client, then under a CPU quota
#       of 50 %.
#     - runs one after the other: parallel runs would load each other.
#
# Usage tips:
#     cd benchmarks/load && scripts/run_all.sh laptop
#     GATEWAY_CPUS=0 DRIVER_CPUS=1-5,7-11 scripts/run_all.sh laptop

set -euo pipefail

MACHINE="${1:?usage: scripts/run_all.sh <machine name>}"
GATEWAY_CPUS="${GATEWAY_CPUS:-0}"
DRIVER_CPUS="${DRIVER_CPUS:-1-5,7-11}"
DURATION="${DURATION:-20}"
OUT="results/${MACHINE}"
CPUS="$(nproc)"

core() {
    local name="$1"; shift
    uv run python -m leastward_load.core_load --machine "$MACHINE" \
        --output "$OUT/core_${name}.json" "$@"
}

core_quota() {
    local name="$1" quota="$2"; shift 2
    systemd-run --user --scope --quiet -p "CPUQuota=${quota}%" -- \
        uv run python -m leastward_load.core_load --machine "$MACHINE" \
        --output "$OUT/core_${name}.json" "$@"
}

service() {
    local name="$1"; shift
    taskset -c "$DRIVER_CPUS" uv run python -m leastward_load.service_load \
        --machine "$MACHINE" --gateway-cpus "$GATEWAY_CPUS" --duration "$DURATION" \
        --output "$OUT/service_${name}.json" "$@"
}

core idle --threads 1,2,4,8,12,24 --calls 30
core burners --threads 1,2,4,8,12,24 --calls 30 --burners "$CPUS"
core_quota quota_100 100 --cases light,budget,two_blocks --threads 1,2,4 --calls 30
core_quota quota_50 50 --cases light,budget,two_blocks --threads 1,2 --calls 30

service light_50 --client light:50
service light_160 --client light:160
service light_200 --client light:200
service light_250 --client light:250
service light_300 --client light:300
service light_400 --client light:400
service light_800 --client light:800
service light_160_no_cache --client light:160 --no-token-cache
service light_200_no_cache --client light:200 --no-token-cache
service light_250_no_cache --client light:250 --no-token-cache
service light_300_no_cache --client light:300 --no-token-cache
service light_400_no_cache --client light:400 --no-token-cache
service light_50_bomb_1 --client light:50 --client bomb:1
service light_50_bomb_3 --client light:50 --client bomb:3
service light_50_join_bomb_1 --client light:50 --client join_bomb:1
service light_50_two_blocks_20 --client light:50 --client two_blocks:20
service light_50_quota_50 --client light:50 --cpu-quota 50
service light_50_budget_20_quota_50 --client light:50 --client budget:20 --cpu-quota 50
service light_50_two_blocks_20_quota_50 --client light:50 --client two_blocks:20 --cpu-quota 50
