#!/usr/bin/env bash
# Installs the extension into throwaway Ghidra settings and serves a fixture headlessly.
# With one fixture, checks the MCP connection and program discovery. With two, checks VT.
#
# Usage: ci/smoke-test.sh <ghidra-install-dir> <extension-zip> <fixture-v1> [fixture-v2]
# SMOKE_DEBUG=dwarf (default) or pdb: which debug info the fixtures carry.
# SMOKE_PROFILE overrides the catalog. Without it, one fixture tests the server default (core)
# and two fixtures select version-tracking.
set -euo pipefail

GHIDRA="$1"
ZIP="$2"
V1="$3"
V2="${4:-}"
PORT="${SMOKE_PORT:-8799}"
profile_arg="${SMOKE_PROFILE:-}"
if [[ -z "$profile_arg" && -n "$V2" ]]; then
	profile_arg=version-tracking
fi
PROFILE="${profile_arg:-core}"
WORK="$(mktemp -d)"
SERVER_PID=""
trap '[ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null; rm -rf "$WORK" 2>/dev/null || true' EXIT

extract_zip() { unzip -q "$1" -d "$2"; }

# Git Bash on Windows: use the .bat launcher and Windows paths (handy for running locally).
case "$(uname -s)" in
	MINGW* | MSYS* | CYGWIN*)
		win() { cygpath -w "$1"; }
		headless() { cmd //c "$(win "$GHIDRA/support/analyzeHeadless.bat")" "$@" < /dev/null; }
		# The Windows runner uses 7-Zip to install Ghidra and may lack unzip.
		if command -v 7z > /dev/null; then
			extract_zip() { 7z x -y "-o$(win "$2")" "$(win "$1")" > /dev/null; }
		fi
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
	extract_zip "$ZIP" "$ext"
	echo "Installed $(basename "$ZIP") into $ext"
done

fixtures=("$(win "$V1")")
if [[ -n "$V2" ]]; then
	fixtures+=("$(win "$V2")")
fi
headless "$(win "$WORK/project")" smoke -import "${fixtures[@]}" > "$WORK/import.log" 2>&1 \
	|| { tail -50 "$WORK/import.log"; exit 1; }
grep -q "Import succeeded" "$WORK/import.log"

v1name="$(basename "$V1")"
log="$WORK/serve.log"
serve_args=(port="$PORT" seconds="${SMOKE_SECONDS:-300}")
if [[ -n "$profile_arg" ]]; then
	serve_args+=(profile="$profile_arg")
fi
headless "$(win "$WORK/project")" smoke -process "$v1name" -noanalysis \
	-postScript BangerMcpServe.java "${serve_args[@]}" > "$log" 2>&1 &
SERVER_PID=$!

for _ in $(seq 1 240); do
	grep -qF ", $PROFILE, " "$log" && break
	if ! kill -0 "$SERVER_PID" 2>/dev/null; then
		cat "$log"
		echo "Headless Ghidra exited before the server started" >&2
		exit 1
	fi
	sleep 0.5
done
grep -F ", $PROFILE, " "$log" || { cat "$log"; exit 1; }

rpc() {
	curl -fsS --connect-timeout 5 --max-time 90 \
		-H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
		-H 'MCP-Protocol-Version: 2025-11-25' \
		-d "$1" \
		"http://127.0.0.1:$PORT/mcp"
}
call() { # tool, json-args
	rpc "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"$1\",\"arguments\":$2}}"
}
expect() { # description, haystack, needle
	if ! grep -q -- "$3" <<<"$2"; then
		echo "FAIL: $1 (expected '$3')" >&2
		echo "$2" | head -c 2000 >&2
		exit 1
	fi
	echo "ok: $1"
}

if [[ -z "$V2" ]]; then
	init='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"banger-smoke","version":"1"}}}'
	expect "initialize" "$(rpc "$init")" '"name":"banger-ghidra"'
	rpc '{"jsonrpc":"2.0","method":"notifications/initialized"}' > /dev/null
	expect "protocol ping" "$(rpc '{"jsonrpc":"2.0","id":2,"method":"ping"}')" '"result":{}'
	expect "discover tools" "$(rpc '{"jsonrpc":"2.0","id":3,"method":"tools/list"}')" '"name":"list_programs"'
	expect "discover fixture" "$(call list_programs '{}')" "$v1name"
	debug="${SMOKE_DEBUG:-dwarf}"
	expect "$debug applied" "$(call program_info "{\"program\":\"$v1name\"}")" "${debug}_loaded\\\\\":true"
	if [[ "$PROFILE" == core ]]; then
		edit="{\"program\":\"$v1name\",\"operations\":[{\"tool\":\"set_comment\",\"args\":{\"target\":\"fixture::checksum\",\"comment\":\"Connector smoke test\"}}]}"
		expect "core annotation" "$(call batch_annotate "$edit")" '\\"applied\\":1'
		expect "undo annotation" "$(call undo "{\"program\":\"$v1name\"}")" '\\"undone\\":'
	fi
else
	v2name="$(basename "$V2")"
	expect "custom correlators discovered" "$(call vt_list_correlators '{}')" 'BangerMCP: Exact Mangled Name Match'
	expect "pipeline" "$(call vt_run_pipeline "{\"source\":\"$v1name\",\"destination\":\"$v2name\",\"name\":\"smoke\",\"wait_seconds\":60}")" '\\"state\\":\\"done\\"'
	report="$(call vt_diff_report '{"session":"smoke","wait_seconds":60}')"
	expect "report: new function" "$report" 'fixture::validate_packet'
	expect "report: changed function" "$report" 'fixture::checksum'
fi

expect "shutdown" "$(call shutdown '{}')" 'stopping'
for _ in $(seq 1 60); do
	grep -q "BangerMCP stopped" "$log" && break
	sleep 0.5
done
expect "server stopped" "$(cat "$log")" 'BangerMCP stopped'
wait "$SERVER_PID" 2>/dev/null || true
SERVER_PID=""
echo "Smoke test passed"
