#!/bin/sh
set -eu

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
"$repo_root/spikes/fetch-xterm-headless.sh"
deno="$repo_root/.phase1/deno/host/deno"
output="$repo_root/target/release/keel-xterm-renderer"
temporary="$output.partial"
"$deno" compile --quiet --no-check \
    --output "$temporary" \
    "$repo_root/spikes/keel-xterm-renderer.ts"
if [ "$(uname -s)" = Darwin ]; then
    codesign --force --sign - "$temporary"
fi
mv "$temporary" "$output"
"$output" --version
# `cargo run` sets LD_LIBRARY_PATH on Linux, and Deno refuses to spawn a
# child with it set unless it holds every run permission. The renderer needs
# no library path, so the test runs without it.
env -u LD_LIBRARY_PATH "$deno" run --quiet --allow-run="$output" \
    "$repo_root/spikes/test-xterm-renderer.ts" "$output"
