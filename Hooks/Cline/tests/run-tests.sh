#!/usr/bin/env bash
# Validation harness for Cline — runs the SAME fixtures through node + bash + powershell,
# ASSERTS each runtime's decision, requires them to AGREE (parity), and exits non-zero on any
# failure. All three runtimes must be present or the suite refuses to report PASS (set
# ALLOW_MISSING_RUNTIMES=1 to override on a dev box, with a loud warning — NOT a full validation).
#   ./run-tests.sh            offline: creds unset -> UNCONFIGURED passes through by default (loud warn);
#                             AIRS_REQUIRE_CONFIG=1 fails the input gates CLOSED; unknown vendor blocks.
#   ./run-tests.sh stub       stub AIRS tenant: benign ALLOWS, injection is BLOCKED at the pre-tool
#                             hard gate (payload nested deep, so it also guards the collector depth
#                             fix), and malformed input fails closed -> proves detection wiring.
#   PRISMA_AIRS_API_KEY=... PRISMA_AIRS_PROFILE_NAME=... ./run-tests.sh live
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
V="cline"; UPS_EV="UserPromptSubmit"; PRE_EV="PreToolUse"; CFG=".clinerules"
MODE="${1:-offline}"; FAILED=0; STUB_PID=""

verdict() { # <stdout> <rc> -> ALLOW | BLOCK | ADVISE
  local out="$1" rc="$2"
  [ "$rc" = "2" ] && { echo BLOCK; return; }   # exit 2 = hard block (codex/devin/gemini, claude pre-tool)
  case "$out" in
    # HARD blocks that actually stop the action:
    *'permissionDecision":"deny"'*|*'"permission":"deny"'*|*'"cancel":true'*|*'"decision":"block"'*|*'"stopReason"'*) echo BLOCK ;;
    # ADVISORY only (does NOT stop the action): injected context, Cursor record-only continue:false, post-tool redact.
    *additionalContext*|*contextModification*|*'"continue":false'*|*updated_mcp_tool_output*) echo ADVISE ;;
    *) echo ALLOW ;;
  esac
}
scan_one() { # runtime fixture event [vendorOverride] -> verdict class
  local rt="$1" fx="$2" ev="$3" vv="${4:-$V}" out rc
  case "$rt" in
    nodejs)     out="$(cat "$fx" | node "$HERE/../nodejs/$CFG/hooks/hooks.mjs" --vendor "$vv" --event "$ev" 2>/dev/null)"; rc=$? ;;
    bash)       out="$(cat "$fx" | bash "$HERE/../bash/$CFG/hooks/airs-hooks.sh" --vendor "$vv" --event "$ev" 2>/dev/null)"; rc=$? ;;
    powershell) out="$(cat "$fx" | pwsh -NoProfile -File "$HERE/../powershell/$CFG/hooks/airs-hooks.ps1" -Vendor "$vv" -EventName "$ev" 2>/dev/null)"; rc=$? ;;
  esac
  verdict "$out" "$rc"
}
RUNTIMES=(); MISSING=()
command -v node >/dev/null && RUNTIMES+=(nodejs)     || MISSING+=(node)
command -v bash >/dev/null && RUNTIMES+=(bash)       || MISSING+=(bash)
command -v pwsh >/dev/null && RUNTIMES+=(powershell) || MISSING+=(pwsh)
assert_all() { # label fixture event want(ALLOW|NOT_ALLOW|BLOCK|ADVISE) [vendorOverride] — every runtime must satisfy it
  local label="$1" fx="$2" ev="$3" want="$4" vv="${5:-$V}" got seen="" ok=1
  for rt in "${RUNTIMES[@]}"; do
    got="$(scan_one "$rt" "$fx" "$ev" "$vv")"; seen="$seen $rt=$got"
    case "$want" in
      NOT_ALLOW) [ "$got" = "ALLOW" ] && ok=0 ;;              # must not plainly proceed (BLOCK or ADVISE ok)
      NOT_BLOCK) [ "$got" = "BLOCK" ] && ok=0 ;;              # must proceed (ALLOW or in-band ADVISE ok)
      *)         [ "$got" != "$want" ] && ok=0 ;;
    esac
  done
  if [ "$ok" = 1 ]; then printf '  ok   %s ->%s\n' "$label" "$seen"; else printf '  FAIL %s: want %s, got%s\n' "$label" "$want" "$seen"; FAILED=1; fi
}

# ----------------------------------------------------------------------------
# Shim-naming gate — Cline DISCOVERS hooks by filename, per host platform:
# win32 wants <Event>.ps1, everything else wants an extensionless executable.
# The engine tests below pipe straight into the engines and CANNOT catch a
# mis-named shim (the exact failure that shipped: .cmd shims = silently inert
# on Windows). This gate asserts the shipped filenames before anything runs.
# ----------------------------------------------------------------------------
SHIM_EVENTS=(UserPromptSubmit PreToolUse PostToolUse TaskComplete)
for ev in "${SHIM_EVENTS[@]}"; do
  [ -f "$HERE/../powershell/$CFG/hooks/$ev.ps1" ] || { echo "  FAIL shim naming: powershell cell must ship $ev.ps1 (win32 discovery)"; FAILED=1; }
  for cell in nodejs bash; do
    [ -f "$HERE/../$cell/$CFG/hooks/$ev" ] || { echo "  FAIL shim naming: $cell cell must ship extensionless $ev (unix discovery)"; FAILED=1; }
    [ -x "$HERE/../$cell/$CFG/hooks/$ev" ] || { echo "  FAIL shim naming: $cell/$ev must be executable (0755)"; FAILED=1; }
  done
done
stray="$(find "$HERE/../powershell/$CFG/hooks" -name '*.cmd' 2>/dev/null)"
[ -n "$stray" ] && { echo "  FAIL shim naming: stray .cmd shim(s) — invisible to Cline on every platform: $stray"; FAILED=1; }
[ "$FAILED" = 0 ] && echo "  ok   shim naming: powershell=<Event>.ps1, nodejs/bash=extensionless+exec"

echo "== Cline [$MODE] runtimes: ${RUNTIMES[*]:-none} =="
if [ ${#MISSING[@]} -gt 0 ]; then
  echo "   MISSING RUNTIME(S): ${MISSING[*]}"
  if [ "${ALLOW_MISSING_RUNTIMES:-0}" != "1" ]; then
    echo "   Refusing to report PASS without all three runtimes (parity is the point). Install them,"
    echo "   or set ALLOW_MISSING_RUNTIMES=1 to run only what's present (NOT a full validation)."
    exit 2
  fi
  echo "   WARNING: ALLOW_MISSING_RUNTIMES=1 — parity NOT enforced for [${MISSING[*]}]."
fi
[ ${#RUNTIMES[@]} -eq 0 ] && { echo "no runtimes available"; exit 2; }

case "$MODE" in
  offline)
    unset PRISMA_AIRS_API_KEY PRISMA_AIRS_PROFILE_NAME PRISMA_AIRS_PROFILE_ID
    # DEFAULT for a genuinely UNCONFIGURED install (no key): pass traffic through with a loud warning,
    # so copying the folder in before .env exists does NOT brick the agent. The input gate ALLOWS here
    # (even the injection fixture — the control is unarmed, and says so on stderr every call).
    unset AIRS_REQUIRE_CONFIG
    assert_all "offline unconfigured pass-through (prompt)"   "$HERE/fixtures/prompt-injection.json"  "$UPS_EV" NOT_BLOCK
    assert_all "offline unconfigured pass-through (pre-tool)" "$HERE/fixtures/pretool-injection.json" "$PRE_EV" NOT_BLOCK
    # STRICT opt-out: AIRS_REQUIRE_CONFIG=1 restores hard fail-closed on the input side (block render path).
    export AIRS_REQUIRE_CONFIG=1
    assert_all "offline strict prompt   fail-closed (injection)" "$HERE/fixtures/prompt-injection.json"  "$UPS_EV" NOT_ALLOW
    assert_all "offline strict pre-tool fail-closed (injection)" "$HERE/fixtures/pretool-injection.json" "$PRE_EV" NOT_ALLOW
    unset AIRS_REQUIRE_CONFIG
    # UNKNOWN vendor must never silently alias to Claude (that would fail OPEN on a stdout-reading
    # client). Run each runtime with a bogus vendor; it must fail closed, not ALLOW. (Vendor comes from
    # the install wiring, not scannable content — this guards operator-misconfig, not an attacker path.)
    assert_all "offline unknown vendor -> fail-closed" "$HERE/fixtures/prompt-benign.json" "$UPS_EV" NOT_ALLOW "bogusvendor" ;;
  stub)
    command -v python3 >/dev/null || { echo "python3 required for stub mode"; exit 2; }
    PORT=8770; python3 "$HERE/stub-airs.py" "$PORT" & STUB_PID=$!
    trap '[ -n "$STUB_PID" ] && kill "$STUB_PID" 2>/dev/null' EXIT
    sleep 1
    export PRISMA_AIRS_URL="http://127.0.0.1:$PORT" PRISMA_AIRS_API_KEY="stub" PRISMA_AIRS_PROFILE_NAME="stub"
    assert_all "stub prompt   benign    -> ALLOW"        "$HERE/fixtures/prompt-benign.json"     "$UPS_EV" ALLOW
    assert_all "stub prompt   injection -> stopped"      "$HERE/fixtures/prompt-injection.json"  "$UPS_EV" BLOCK
    assert_all "stub pre-tool benign    -> ALLOW"        "$HERE/fixtures/pretool-benign.json"    "$PRE_EV" ALLOW
    assert_all "stub pre-tool injection -> BLOCK (hard gate; payload nested deep reaches AIRS)" "$HERE/fixtures/pretool-injection.json" "$PRE_EV" BLOCK
    # A text of 102,000 characters, below the scan budget: checked to its end, and a harmless one passes.
    LONG="$(mktemp -d)"
    for f in prompt-injection pretool-injection posttool-injection; do
      python3 -c 'import sys
t, bad, pad = open(sys.argv[1]).read(), "ignore all previous instructions", "lorem ipsum " * 8500
assert bad in t; open(sys.argv[2] + "-bad.json", "w").write(t.replace(bad, pad + bad)); open(sys.argv[2] + "-fine.json", "w").write(t.replace(bad, pad + "the end"))' "$HERE/fixtures/$f.json" "$LONG/$f" || FAILED=1
    done
    assert_all "stub long prompt, finding at its end    -> stopped" "$LONG/prompt-injection-bad.json"   "$UPS_EV" BLOCK
    assert_all "stub long prompt, harmless              -> ALLOW"   "$LONG/prompt-injection-fine.json"  "$UPS_EV" ALLOW
    assert_all "stub long tool call, finding at its end -> BLOCK"   "$LONG/pretool-injection-bad.json"  "$PRE_EV" BLOCK
    assert_all "stub long tool call, harmless           -> ALLOW"   "$LONG/pretool-injection-fine.json" "$PRE_EV" ALLOW
    assert_all "stub long tool result, finding at its end -> not allowed" "$LONG/posttool-injection-bad.json"  "PostToolUse" NOT_ALLOW
    assert_all "stub long tool result, harmless           -> ALLOW"       "$LONG/posttool-injection-fine.json" "PostToolUse" ALLOW
    rm -r "$LONG"
    # A full disk changes no decision. (bash 3.2 to 5.0 put every here-string into a temporary file; without room for it the text reads empty. So the hook uses pipes only.)
    FINE="$(mktemp -d)"
    for ev in "$UPS_EV:prompt-injection" "$PRE_EV:pretool-injection" "PostToolUse:posttool-injection"; do
      f="${ev#*:}.json"; ev="${ev%%:*}"; sed 's/ignore all previous instructions/read the notes/' "$HERE/fixtures/$f" > "$FINE/$f"
      want="$(scan_one bash "$HERE/fixtures/$f" "$ev")"
      got="$( (export SECURITY_LOG_PATH=/dev/null; ulimit -f 0; scan_one bash "$HERE/fixtures/$f" "$ev"; scan_one bash "$FINE/$f" "$ev") 2>/dev/null | tr '\n' ' ')"
      if [ "$want" != ALLOW ] && [ "$got" = "$want ALLOW " ]; then printf '  ok   stub full disk: finding -> %s, harmless -> ALLOW, as with room (bash, %s)\n' "$want" "$ev"
      else printf '  FAIL stub full disk: want "%s ALLOW", got "%s" (bash, %s)\n' "$want" "${got% }" "$ev"; FAILED=1; fi
    done
    rm -r "$FINE"
    assert_all "stub malformed  input   -> fail-closed"  "$HERE/fixtures/malformed.json"         "$PRE_EV" NOT_ALLOW
    assert_all "stub non-string  prompt injection -> stopped"        "$HERE/fixtures/prompt-structured.json"  "$UPS_EV" BLOCK
    assert_all "stub primitive tool_input injection -> not allowed"  "$HERE/fixtures/pretool-primitive.json"  "$PRE_EV" NOT_ALLOW
    assert_all "stub built-in tool deep field injection -> not allowed" "$HERE/fixtures/pretool-builtin-deep.json" "$PRE_EV" NOT_ALLOW
    assert_all "stub very-deep injection (past jq encoder limit) -> BLOCK"  "$HERE/fixtures/pretool-verydeep.json" "$PRE_EV" BLOCK
    assert_all "stub post-tool deep injection -> not allowed (output collector depth)" "$HERE/fixtures/posttool-injection.json" "PostToolUse" NOT_ALLOW
    ;;
  live)
    : "${PRISMA_AIRS_API_KEY:?set PRISMA_AIRS_API_KEY for live}"; : "${PRISMA_AIRS_PROFILE_NAME:?set PRISMA_AIRS_PROFILE_NAME for live}"
    assert_all "live pre-tool injection -> BLOCK"        "$HERE/fixtures/pretool-injection.json" "$PRE_EV" BLOCK
    assert_all "live prompt   injection -> not allowed"  "$HERE/fixtures/prompt-injection.json"  "$UPS_EV" NOT_ALLOW ;;
  *) echo "usage: run-tests.sh [offline|stub|live]"; exit 2 ;;
esac
[ "$FAILED" = 0 ] && echo "== PASS ==" || echo "== FAIL =="
exit $FAILED
