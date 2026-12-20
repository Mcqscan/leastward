#!/usr/bin/env bash
# Long run of the tests on main, on this machine, by hand or every night with
# its timer, as .github/workflows/long_properties.yaml runs it nightly on
# GitHub: the property tests of python/leastward with 10 000 examples each
# (HYPOTHESIS_PROFILE=long) and the differential tests, the rest of its suite,
# the property tests of typescript/leastward with 10 000 runs each
# (PROPERTY_RUNS, on its WebAssembly module in its release profile; needs
# Node, pnpm, the wasm32-unknown-unknown target and wasm-bindgen-cli), then
# each fuzz target of the Rust core (rust/leastward/fuzz) for 15 minutes
# with cargo-fuzz on the nightly toolchain, from corpora seeded with the
# vectors.
#
# - Runs on origin/main only, in a worktree of its own
#   (~/.cache/leastward-long-tests/main, detached): the checkout this script is
#   run from is only fetched, never changed. The worktree keeps its .venv, the
#   Rust build outputs, the Hypothesis example database and the fuzz corpora
#   from one night to the next; everything else is cleaned before a run.
# - Runs only when origin/main changed, since the last run, in what the tests
#   cover (PATH_LIST below); --force runs anyway. The first run always runs.
# - Every step runs, even when an earlier one failed. Each step writes a log in
#   ~/.cache/leastward-long-tests/logs/<date>_<commit>/ (logs/latest links to
#   the last run), with a line per step in summary.txt. A failing fuzz input is
#   copied there too, to replay with `cargo +nightly fuzz run <target> <file>`.
#   A failed run sends a desktop notification and exits with 1.
# - Keeps the machine from sleeping while it runs (systemd-inhibit), when the
#   session allows it.
# - The timer (--install) starts it at 02:00 at the lowest CPU and I/O
#   priority; a night missed while the machine was off or asleep runs at the
#   next boot or wake-up. It runs a copy of this script
#   (~/.cache/leastward-long-tests/long_tests.sh, refreshed from main on each
#   run) on the repository it was installed from (LEASTWARD_REPO), so that the
#   branch checked out there does not matter.
#
# Usage:
#   scripts/long_tests.sh --install     # systemd user timer, nightly at 02:00
#   scripts/long_tests.sh --uninstall   # removes the timer (keeps the state)
#   scripts/long_tests.sh [--force]     # one run now
#   systemctl --user start leastward-long-tests.service   # one run now, in the background
#   systemctl --user list-timers leastward-long-tests.timer
#   journalctl --user -u leastward-long-tests.service
#   cat ~/.cache/leastward-long-tests/logs/latest/summary.txt
# The state directory can be moved with LEASTWARD_LONG_TESTS_DIR. Removing it
# resets everything; then run `git worktree prune`.

set -uo pipefail

# what the tests cover, as in long_properties.yaml
PATH_LIST=(python/leastward rust Cargo.toml Cargo.lock spec/vectors spec/compression
           uv.lock pyproject.toml typescript/leastward typescript/pnpm-lock.yaml)
FUZZ_SECONDS=900
UNIT=leastward-long-tests

SCRIPT=$(readlink -f "$0")
REPO=${LEASTWARD_REPO:-$(git -C "$(dirname "$SCRIPT")" rev-parse --show-toplevel)} || exit 1
STATE_DIR=${LEASTWARD_LONG_TESTS_DIR:-$HOME/.cache/leastward-long-tests}
INSTALLED_SCRIPT=$STATE_DIR/long_tests.sh
WORKTREE=$STATE_DIR/main
UNIT_DIR=${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user

# systemd user services start with a minimal PATH
export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"

usage() {
    echo "usage: $0 [--force | --install | --uninstall]" >&2
}

install_units() {
    mkdir -p "$UNIT_DIR" "$STATE_DIR"
    cp "$SCRIPT" "$INSTALLED_SCRIPT"

    cat > "$UNIT_DIR/$UNIT.service" <<EOF
[Unit]
Description=Leastward long property tests and fuzzing on main

[Service]
Type=oneshot
Environment=LEASTWARD_REPO=$REPO
Environment=LEASTWARD_LONG_TESTS_DIR=$STATE_DIR
ExecStart=$INSTALLED_SCRIPT
Nice=19
IOSchedulingClass=idle
TimeoutStartSec=8h
EOF

    cat > "$UNIT_DIR/$UNIT.timer" <<EOF
[Unit]
Description=Leastward long property tests and fuzzing on main, nightly

[Timer]
OnCalendar=*-*-* 02:00:00
Persistent=true

[Install]
WantedBy=timers.target
EOF

    systemctl --user daemon-reload
    systemctl --user enable --now "$UNIT.timer"
    systemctl --user list-timers "$UNIT.timer"
}

uninstall_units() {
    systemctl --user disable --now "$UNIT.timer" 2>/dev/null
    rm -f "$UNIT_DIR/$UNIT.service" "$UNIT_DIR/$UNIT.timer" "$INSTALLED_SCRIPT"
    systemctl --user daemon-reload
    echo "timer removed; the state stays in $STATE_DIR"
}

force=0
case "${1:-}" in
    --install) install_units; exit ;;
    --uninstall) uninstall_units; exit ;;
    --force) force=1 ;;
    "") ;;
    *) usage; exit 2 ;;
esac

if [ -z "${LONG_TESTS_INHIBITED:-}" ] && systemd-inhibit --what=sleep:idle true 2>/dev/null; then
    LONG_TESTS_INHIBITED=1 exec systemd-inhibit --what=sleep:idle --who=leastward \
        --why="long tests running" "$SCRIPT" "$@"
fi

mkdir -p "$STATE_DIR/logs"
exec 9> "$STATE_DIR/lock"
if ! flock -n 9; then
    echo "another run is in progress" >&2
    exit 1
fi

notify_failure() {
    notify-send -u critical "Leastward long tests failed" "$1" 2>/dev/null || true
}

if ! git -C "$REPO" fetch --quiet origin main; then
    notify_failure "git fetch of main failed"
    exit 1
fi

commit=$(git -C "$REPO" rev-parse origin/main)
last=$(cat "$STATE_DIR/last_tested" 2>/dev/null || true)
if [ "$force" = 0 ] && [ -n "$last" ] \
        && git -C "$REPO" cat-file -e "$last^{commit}" 2>/dev/null \
        && git -C "$REPO" diff --quiet "$last" "$commit" -- "${PATH_LIST[@]}"; then
    echo "main at ${commit:0:7}: nothing to test changed since ${last:0:7}"
    exit 0
fi

if [ -e "$WORKTREE/.git" ]; then
    git -C "$WORKTREE" checkout --quiet --detach --force "$commit" || exit 1
    git -C "$WORKTREE" clean -fdxq -e .venv -e /target -e .hypothesis \
        -e /rust/leastward/fuzz/target -e /rust/leastward/fuzz/corpus || exit 1
else
    git -C "$REPO" worktree prune
    git -C "$REPO" worktree add --quiet --detach "$WORKTREE" "$commit" || exit 1
fi

# a new file, not a rewrite of the one bash is reading
if [ -f "$INSTALLED_SCRIPT" ] && [ -f "$WORKTREE/scripts/long_tests.sh" ]; then
    cp "$WORKTREE/scripts/long_tests.sh" "$INSTALLED_SCRIPT.new" \
        && mv "$INSTALLED_SCRIPT.new" "$INSTALLED_SCRIPT"
fi

run_dir=$STATE_DIR/logs/$(date +%Y-%m-%d_%H%M)_${commit:0:7}
mkdir -p "$run_dir"
ln -sfn "$run_dir" "$STATE_DIR/logs/latest"
summary=$run_dir/summary.txt
echo "main at $commit, started $(date '+%Y-%m-%d %H:%M')" > "$summary"
failed=0
step_number=0

# run_step <name> <directory> <command...>: runs the command in the directory,
# logs its output and adds a line to the summary
run_step() {
    local name=$1 dir=$2
    shift 2
    step_number=$((step_number + 1))
    local log
    log=$(printf '%s/%02d_%s.log' "$run_dir" "$step_number" "$name")
    local start=$SECONDS status=PASS

    if ! (cd "$dir" && "$@") > "$log" 2>&1; then
        status=FAIL
        failed=1
    fi

    printf '%s  %-34s %4d min  %s\n' "$status" "$name" $(((SECONDS - start) / 60)) \
        "$(basename "$log")" | tee -a "$summary"
    [ "$status" = PASS ]
}

# the native module is rebuilt each time, so it is never older than the core
if ! run_step install "$WORKTREE" uv sync --locked --all-packages --reinstall-package leastward; then
    notify_failure "main ${commit:0:7}: install failed, see $summary"
    exit 1
fi

echo "$commit" > "$STATE_DIR/last_tested"

library=$WORKTREE/python/leastward
export HYPOTHESIS_PROFILE=long
# per test: examples, invalid ones, time, and the events it records
export PYTEST_ADDOPTS=--hypothesis-show-statistics
all="differential or not differential"

for test_file in "$library"/tests/test_properties_*.py; do
    name=$(basename "$test_file" .py)
    run_step "${name#test_}" "$library" uv run pytest -v -m "$all" "tests/$name.py"
done

run_step rest_of_suite "$library" \
    uv run pytest -v -m "$all" --ignore-glob "tests/test_properties_*.py"

typescript=$WORKTREE/typescript/leastward
if run_step typescript_build "$typescript" \
        bash -c "pnpm install --frozen-lockfile && pnpm build:wasm"; then
    run_step typescript_properties "$typescript" env PROPERTY_RUNS=10000 \
        node --expose-gc --test --disable-warning=ExperimentalWarning tests/properties.test.ts
fi

core=$WORKTREE/rust/leastward
run_step seed_corpus "$core" python3 fuzz/seed_corpus.py

target_list=$(cd "$core" && cargo +nightly fuzz list)
if [ -z "$target_list" ]; then
    echo "FAIL  no fuzz target listed (cargo +nightly fuzz list)" | tee -a "$summary"
    failed=1
fi

# an allocation past 256 MB or an input past 60 s fails, as a crash does; a token
# at the symbol cap takes ~0.5 s, about 30 s under the fuzzer's instrumentation
for target in $target_list; do
    if ! run_step "fuzz_$target" "$core" cargo +nightly fuzz run "$target" -- \
            -max_total_time=$FUZZ_SECONDS -timeout=60 -malloc_limit_mb=256 \
            -rss_limit_mb=2048; then
        if [ -d "$core/fuzz/artifacts/$target" ]; then
            cp -r "$core/fuzz/artifacts/$target" "$run_dir/artifacts_$target"
        fi
    fi
done

echo "finished $(date '+%Y-%m-%d %H:%M')" >> "$summary"

if [ "$failed" = 1 ]; then
    notify_failure "main ${commit:0:7}: see $summary"
    exit 1
fi
