#!/usr/bin/env bash
# Install smoke test: installs the built extension zip into a throwaway Ghidra settings folder,
# imports two builds of the fixture, serves them headlessly with BangerMcpServe.java and
# drives a symbols-first version tracking run over HTTP with curl.
#
# Usage: ci/smoke-test.sh <ghidra-install-dir> <extension-zip> <fixture-v1> <fixture-v2>
# SMOKE_DEBUG=dwarf (default) or pdb: which debug info the fixtures carry.
set -euo pipefail

GHIDRA="$1"
ZIP="$2"
V1="$3"
V2="$4"
PORT="${SMOKE_PORT:-8799}"
WORK="$(mktemp -d)"
SERVER_PID=""
trap '[ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null; rm -rf "$WORK" 2>/dev/null || true' EXIT

# Git Bash on Windows: use the .bat launcher and Windows paths (handy for running locally).
case "$(uname -s)" in
	MINGW* | MSYS* | CYGWIN*)
		win() { cygpath -w "$1"; }
		headless() { cmd //c "$(win "$GHIDRA/support/analyzeHeadless.bat")" "$@" < /dev/null; }
		;;
	*)
		win() { printf '%s' "$1"; }
		headless() { "$GHIDRA/support/analyzeHeadless" "$@"; }
		;;
esac

export GHIDRA_HEADLESS_JAVA_OPTIONS="-Dapplication.settingsdir=$(win "$WORK/settings")"
version="$(sed -n 's/^application.version=//p' "$GHIDRA/Ghidra/application.properties" | tr -d '\r')"
# Ghidra names the folder "ghidra" when the settings dir is inside the user's home, and
# "<user>-ghidra" otherwise (mktemp gives /tmp on Linux), so install into both.
mkdir -p "$WORK/project"
for app in ghidra "${USER:-${USERNAME:-$(id -un)}}-ghidra"; do
	ext="$WORK/settings/$app/ghidra_${version}_PUBLIC/Extensions"
	mkdir -p "$ext"
	unzip -q "$ZIP" -d "$ext"
	echo "Installed $(basename "$ZIP") into $ext"
done

headless "$(win "$WORK/project")" smoke -import "$(win "$V1")" "$(win "$V2")" > "$WORK/import.log" 2>&1 \
	|| { tail -50 "$WORK/import.log"; exit 1; }
grep -q "Import succeeded" "$WORK/import.log"

v1name="$(basename "$V1")"
v2name="$(basename "$V2")"
log="$WORK/serve.log"
headless "$(win "$WORK/project")" smoke -process "$v1name" -noanalysis \
	-postScript BangerMcpServe.java port="$PORT" seconds="${SMOKE_SECONDS:-300}" > "$log" 2>&1 &
SERVER_PID=$!

for _ in $(seq 1 240); do
	grep -q "BangerMCP listening" "$log" && break
	if ! kill -0 "$SERVER_PID" 2>/dev/null; then
		cat "$log"
		echo "Headless Ghidra exited before the server started" >&2
		exit 1
	fi
	sleep 0.5
done
grep "BangerMCP listening" "$log" || { cat "$log"; exit 1; }

call() { # tool, json-args
	curl -fsS -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
		-H 'MCP-Protocol-Version: 2025-11-25' \
		-d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"$1\",\"arguments\":$2}}" \
		"http://127.0.0.1:$PORT/mcp"
}
expect() { # description, haystack, needle
	if ! grep -q -- "$3" <<<"$2"; then
		echo "FAIL: $1 (expected '$3')" >&2
		echo "$2" | head -c 2000 >&2
		exit 1
	fi
	echo "ok: $1"
}

expect "ping" "$(call ping '{}')" '\\"server\\":\\"banger-ghidra\\"'
expect "list_programs" "$(call list_programs '{}')" "$v2name"
debug="${SMOKE_DEBUG:-dwarf}"
expect "$debug applied" "$(call program_info "{\"program\":\"$v1name\"}")" "${debug}_loaded\\\\\":true"
expect "custom correlators discovered" "$(call vt_list_correlators '{}')" 'BangerMCP: Exact Mangled Name Match'
expect "pipeline" "$(call vt_run_pipeline "{\"source\":\"$v1name\",\"destination\":\"$v2name\",\"name\":\"smoke\",\"wait_seconds\":60}")" '\\"state\\":\\"done\\"'
report="$(call vt_diff_report '{"session":"smoke","wait_seconds":60}')"
expect "report: new function" "$report" 'fixture::validate_packet'
expect "report: changed function" "$report" 'fixture::checksum'

expect "shutdown" "$(call shutdown '{}')" 'stopping'
for _ in $(seq 1 60); do
	grep -q "BangerMCP stopped" "$log" && break
	sleep 0.5
done
expect "server stopped" "$(cat "$log")" 'BangerMCP stopped'
wait "$SERVER_PID" 2>/dev/null || true
SERVER_PID=""
echo "Smoke test passed"
