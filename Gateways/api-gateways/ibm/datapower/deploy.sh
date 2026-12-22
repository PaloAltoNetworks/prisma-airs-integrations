#!/usr/bin/env bash
# Installs Prisma AIRS for IBM DataPower Gateway in one DataPower domain, over DataPower's REST management interface.
#
#   cp example.env .env      # fill in your values
#   chmod 600 .env
#   ./deploy.sh --env-file=.env
#   ./deploy.sh --env-file=.env --dry-run     # checks the settings and prints what it would send; calls nothing
#   ./deploy.sh --env-file=.env --key-only    # a new key: writes only the user agent's header value, then saves
#
# DP_PASSWORD and AIRS_API_KEY are read only from the env file or the environment, never from the command line, where
# other users of the machine could see them. Nor does the script put them, or the front side's private key, on another
# program's command line: curl reads the credentials from a private file (-K) and every request body from its standard
# input. None of them is ever printed: the key's length at most.
#
# In order: checks every setting; makes the domain when it is missing (NeighborDomain default); uploads the root
# certificates (and the front side's key and certificate) to cert:///, and the scripts and settings to local:///airs/;
# renders src/config/airs.cfg and runs it with ExecConfig; writes the key into the user agent airs-ua; flushes the
# script cache; checks that every object it made is up; then saves the domain, and default too when DataPower reports
# the domain's definition there (it is kept in default) as not saved, or that state can't be read. A run whose objects
# are not all up saves nothing.
# A later run first removes the objects of airs.cfg's names that the domain holds, so each run makes them afresh: the
# gateways stop for a few seconds, or up to about three minutes right after TLS traffic to a backend (DataPower holds a
# removed TLS profile while its pooled connections are open).
#
# --key-only is the way to change the key. It needs only DP_*, AIRS_API_KEY and AIRS_ENDPOINT, and it changes nothing
# but the key: it reads user agent airs-ua (an earlier full run made it), checks that its one header policy is the one
# deploy.sh writes, puts the new key in that policy's value, reads the length back, checks the user agent is up and
# saves the domain. No upload and no ExecConfig, so no gateway is made again. Saving the domain also saves any other
# unsaved change in it.
#
# Needs: bash 3.2 or later, curl, jq and base64; openssl, when present, also reads the certificates.
set -euo pipefail
shopt -u patsub_replacement 2>/dev/null || true   # bash 5.2 and later: an & in a pattern substitution's value stays an &
export LC_ALL=C

KEY_PLACEHOLDER="airs-key-placeholder"   # airs.cfg's value for the key, until the user agent is written over REST
UA_NAME="airs-ua"                        # the user agent and XML manager airs.cfg makes
XMLMGR_NAME="airs-xmlmgr"
# The settings airs-core.js reads that a gateway may set for itself (LLM_SETTINGS, MCP_SETTINGS). Not here:
# prismaAirsEndpoint (AIRS_ENDPOINT, the domain's own), type (each script's own leg), airsDescriptions (a JSON object,
# for airs-config.json).
GATEWAY_SETTINGS=" apiFormat enforcementMode failOpen failClosedOnUnknown onScanError scanMessageRoles maxScanChars truncationFailClosed applyDlpMasking mcpBatchLimit blockStatus appName agentId agentVersion currentProfile toolProfile allowDocumentReferences "
NOT_IN_RELEASE=" scanRetries breakerFailures breakerCooldownS verdictCacheTtlS prismaAirsAuthMode allowOpenStreams forceClaudeCode hookMode "
readonly KEY_PLACEHOLDER UA_NAME XMLMGR_NAME GATEWAY_SETTINGS NOT_IN_RELEASE

usage() {
  local fd=1
  [[ "${1:-0}" == 0 ]] || fd=2
  cat >&"$fd" <<'EOF'
Usage: ./deploy.sh --env-file=FILE [--dry-run]

Settings, from the env file or the environment (example.env has each one):
  DP_MGMT_URL          DataPower's REST management interface: https://host[:port] (DataPower's default port is 5554)
  DP_USER, DP_PASSWORD   an administrator; DP_PASSWORD from the env file or the environment only
  DP_DOMAIN            the domain, made when missing (default airs)
  DP_INSECURE_TLS      true accepts the management interface's self-signed certificate (default false)
  AIRS_API_KEY         the Prisma AIRS API key (env file or environment only)
  AIRS_PROFILE         the Prisma AIRS security profile: its name, or its UUID
  AIRS_ENDPOINT        the Prisma AIRS host for the key's region (default service.api.aisecurity.paloaltonetworks.com)
  LLM_FRONT_PORT       the port the LLM gateway airs-llm listens on
  LLM_BACKEND_URL      where it forwards each request: http(s)://host[:port], no path
  MCP_FRONT_PORT, MCP_BACKEND_URL   the same for the MCP gateway airs-mcp: both, or neither
  FRONT_TLS            true: the gateways listen with TLS (default); false: plain HTTP
  FRONT_TLS_CERT_PEM, FRONT_TLS_KEY_PEM   with FRONT_TLS=true: the gateways' certificate and unencrypted private key
  CA_AIRS_PEM          the root certificate Prisma AIRS's certificate chains to
  CA_BACKEND_PEM       the root certificate the backends' certificates chain to (needed for an https backend)
  LLM_SETTINGS, MCP_SETTINGS   a gateway's own settings, over airs-config.json's: a JSON object (default none)
  BACK_TIMEOUT         seconds the back side may stay idle (default 300)
  FRONT_TIMEOUT        seconds the front side may stay idle (default BACK_TIMEOUT + 60)
  MAX_MESSAGE_KB       the largest request or reply either gateway takes, in KB, 1024 to 1048576 (default 25600)

Options:
  --env-file=FILE      the settings file: NAME=value lines, one per setting, read as text (nothing in it is run)
  --dry-run            checks the settings, prints airs.cfg and airs-config.json as they would be sent, calls nothing
  --key-only           a new key, nothing else: writes AIRS_API_KEY into user agent airs-ua, which an earlier run made,
                       and saves the domain (with any other unsaved change in it); no upload, no ExecConfig. Reads only
                       DP_MGMT_URL, DP_USER, DP_PASSWORD, DP_DOMAIN, DP_INSECURE_TLS, AIRS_API_KEY and AIRS_ENDPOINT
  -h, --help           this text
EOF
  exit "${1:-0}"
}

ENV_FILE=""; DRY_RUN=no; KEY_ONLY=no
for arg in "$@"; do
  case "$arg" in
    --env-file=*) ENV_FILE="${arg#*=}" ;;
    --dry-run)    DRY_RUN=yes ;;
    --key-only)   KEY_ONLY=yes ;;
    -h|--help)    usage 0 ;;
    --airs-api-key=*|--api-key=*|--key=*)
      echo "The key is not accepted on the command line: put AIRS_API_KEY in the env file." >&2; exit 1 ;;
    --dp-password=*|--password=*)
      echo "The password is not accepted on the command line: put DP_PASSWORD in the env file." >&2; exit 1 ;;
    *) echo "Unknown option: ${arg%%=*}" >&2; usage 1 ;;
  esac
done
readonly DRY_RUN KEY_ONLY
trim()  { local s="$1"; s="${s#"${s%%[![:space:]]*}"}"; s="${s%"${s##*[![:space:]]}"}"; printf '%s' "$s"; }
lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }
refuse() { printf '%s\n' "$*" >&2; exit 1; }

# ----- the env file: NAME=value lines, read as text -------------------------------------------------------------------
# Nothing in the file is run or expanded, so a password may hold the shell's own characters, and no part of it ends up on
# the screen in an error message of bash's. A value may stand in single quotes (as it is; '\'' gives a quote) or in double quotes (a
# backslash keeps the quote, dollar, backtick or backslash after it). A # after a space starts a comment.
ENV_NAMES=" DP_MGMT_URL DP_USER DP_PASSWORD DP_DOMAIN DP_INSECURE_TLS AIRS_API_KEY AIRS_PROFILE AIRS_ENDPOINT LLM_FRONT_PORT LLM_BACKEND_URL MCP_FRONT_PORT MCP_BACKEND_URL FRONT_TLS FRONT_TLS_CERT_PEM FRONT_TLS_KEY_PEM CA_AIRS_PEM CA_BACKEND_PEM LLM_SETTINGS MCP_SETTINGS BACK_TIMEOUT FRONT_TIMEOUT MAX_MESSAGE_KB LOG_TARGET "
read_env() {
  local line name v got c d i n=0 re='^[[:space:]]*(export[[:space:]]+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$' re_rest='^[[:space:]]*$|^[[:space:]]+#'
  while IFS= read -r line || [[ -n "$line" ]]; do
    n=$((n + 1)); v="$(trim "$line")"
    if [[ -z "$v" || "$v" == '#'* ]]; then continue; fi
    [[ "$line" =~ $re ]] || refuse "$1, line $n: not a NAME=value line (no spaces around the =)"
    name="${BASH_REMATCH[2]}"; v="${BASH_REMATCH[3]}"
    # the name isn't repeated: a key or a password that slipped onto a line of its own would stand there
    [[ "$ENV_NAMES" == *" $name "* ]] || refuse "$1, line $n: the name there is not one of deploy.sh's settings (./deploy.sh -h lists them)"
    v="${v#"${v%%[![:space:]]*}"}"
    case "$v" in
      \'*) v="${v#\'}"; got=""
          while :; do
            [[ "$v" == *\'* ]] || refuse "$1, line $n: the single quote that opens $name's value has no end on that line"
            got="$got${v%%\'*}"; v="${v#*\'}"
            if [[ "$v" == "\\''"* ]]; then got="$got'"; v="${v:3}"; else break; fi
          done
          [[ "$v" =~ $re_rest ]] || refuse "$1, line $n: there is more after the quote that closes $name's value" ;;
      \"*) got=""; i=1
          while :; do
            c="${v:$i:1}"; i=$((i + 1))
            [[ -n "$c" ]] || refuse "$1, line $n: the double quote that opens $name's value has no end on that line"
            if [[ "$c" == '"' ]]; then break; fi
            if [[ "$c" == "\\" ]]; then d="${v:$i:1}"; case "$d" in '"'|"\\"|'$'|'`') c="$d"; i=$((i + 1)) ;; esac; fi
            got="$got$c"
          done
          [[ "${v:$i}" =~ $re_rest ]] || refuse "$1, line $n: there is more after the quote that closes $name's value" ;;
      *)  got="$(trim "${v%%[[:space:]]#*}")" ;;
    esac
    printf -v "$name" '%s' "$got"
  done < "$1"
}
if [[ -n "$ENV_FILE" ]]; then
  [[ -f "$ENV_FILE" && -r "$ENV_FILE" ]] || refuse "No env file at $ENV_FILE"
  [[ "$(< "$ENV_FILE")" != *$'\r'* ]] || refuse "$ENV_FILE has Windows line endings: save it with Unix ones"
  read_env "$ENV_FILE"
fi

# ----- settings: each checked before anything is sent ---------------------------------------------------------------

DP_MGMT_URL="$(trim "${DP_MGMT_URL:-}")"; DP_USER="$(trim "${DP_USER:-}")"; DP_PASSWORD="${DP_PASSWORD:-}"
DP_DOMAIN="$(trim "${DP_DOMAIN:-airs}")"; DP_INSECURE_TLS="$(lower "$(trim "${DP_INSECURE_TLS:-false}")")"
AIRS_API_KEY="$(trim "${AIRS_API_KEY:-}")"; AIRS_PROFILE="$(trim "${AIRS_PROFILE:-}")"
AIRS_ENDPOINT="$(lower "$(trim "${AIRS_ENDPOINT:-service.api.aisecurity.paloaltonetworks.com}")")"
LLM_FRONT_PORT="$(trim "${LLM_FRONT_PORT:-}")"; LLM_BACKEND_URL="$(trim "${LLM_BACKEND_URL:-}")"
MCP_FRONT_PORT="$(trim "${MCP_FRONT_PORT:-}")"; MCP_BACKEND_URL="$(trim "${MCP_BACKEND_URL:-}")"
FRONT_TLS="$(lower "$(trim "${FRONT_TLS:-true}")")"
FRONT_TLS_CERT_PEM="$(trim "${FRONT_TLS_CERT_PEM:-}")"; FRONT_TLS_KEY_PEM="$(trim "${FRONT_TLS_KEY_PEM:-}")"
CA_AIRS_PEM="$(trim "${CA_AIRS_PEM:-}")"; CA_BACKEND_PEM="$(trim "${CA_BACKEND_PEM:-}")"
LLM_SETTINGS="$(trim "${LLM_SETTINGS:-}")"; MCP_SETTINGS="$(trim "${MCP_SETTINGS:-}")"
BACK_TIMEOUT="$(trim "${BACK_TIMEOUT:-300}")"; FRONT_TIMEOUT="$(trim "${FRONT_TIMEOUT:-}")"
MAX_MESSAGE_KB="$(trim "${MAX_MESSAGE_KB:-25600}")"
LOG_TARGET="$(lower "$(trim "${LOG_TARGET:-file}")")"
BASIC=""
export -n DP_PASSWORD AIRS_API_KEY 2>/dev/null || true   # no program this script starts inherits them

# Required, and not example.env's placeholder (your-..., an example.com host, /path/to/...).
need() {
  [[ -n "$2" ]] || refuse "Missing $1 (./deploy.sh -h lists the settings)"
  local re_example='^[A-Za-z]+://([A-Za-z0-9-]+\.)*example\.(com|net|org)([:/]|$)'
  if [[ "$2" == your-* || "$2" == /path/to/* || "$2" =~ $re_example ]]; then
    refuse "$1 still holds example.env's placeholder: put your value there"
  fi
}
port_ok() { [[ "$1" =~ ^[1-9][0-9]{0,4}$ ]] && (( 10#$1 <= 65535 )); }
# parse_url NAME VALUE SCHEMES: VALUE must be scheme://host[:port], with nothing after it but an optional /. Sets
# U_SCHEME, U_HOST (lowercased), U_PORT (empty when none) and U_URL (without the /).
parse_url() {
  local re='^([A-Za-z]+)://([^/:?#@]+)(:([0-9]+))?/?$'
  local re_host='^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'
  local s what=""
  for s in $3; do what="${what:+$what or }$s://host[:port]"; done
  what="$what, with no path, query or user name"
  [[ "$2" =~ $re ]] || refuse "$1: $what"
  local scheme="${BASH_REMATCH[1]}" host="${BASH_REMATCH[2]}" port="${BASH_REMATCH[4]}"
  U_SCHEME="$(lower "$scheme")"; U_HOST="$(lower "$host")"; U_PORT="$port"
  [[ " $3 " == *" $U_SCHEME "* ]] || refuse "$1: $what"
  [[ "$U_HOST" =~ $re_host && ${#U_HOST} -le 253 ]] || refuse "$1: '$host' is not a host name"
  [[ -z "$U_PORT" ]] || port_ok "$U_PORT" || refuse "$1: the port must be 1 to 65535"
  U_URL="$U_SCHEME://$U_HOST${U_PORT:+:$U_PORT}"
}
# A backend may not be a Prisma AIRS host: the user agent adds the key to every call to one.
not_airs_host() {
  if [[ "$2" == aisecurity.paloaltonetworks.com || "$2" == *.aisecurity.paloaltonetworks.com ]]; then
    refuse "$1: a Prisma AIRS host can't be a backend (the user agent adds the key to every call to it)"
  fi
}
# PEM blocks are counted by their BEGIN and END lines.
OPENSSL="$(command -v openssl || true)"
RE_CERT_BEGIN='^-----BEGIN CERTIFICATE-----$'; RE_CERT_END='^-----END CERTIFICATE-----$'
RE_KEY_BEGIN='^-----BEGIN ([A-Z0-9]+ )*PRIVATE KEY-----$'; RE_KEY_END='^-----END ([A-Z0-9]+ )*PRIVATE KEY-----$'
pem_lines() {   # FILE REGEX: how many lines of FILE match REGEX
  local l n=0
  while IFS= read -r l || [[ -n "$l" ]]; do l="${l%$'\r'}"; if [[ "$l" =~ $2 ]]; then n=$((n + 1)); fi; done < "$1"
  printf '%s' "$n"
}
# One PEM certificate per file, and no private key in it. CERT_SUBJECT is set when openssl is here to read it.
check_cert() {
  local f="$2" pem n
  [[ -f "$f" && -r "$f" ]] || refuse "$1: no readable file at $f"
  pem="$(< "$f")"
  (( ${#pem} <= 65536 )) || refuse "$1: $f is larger than one certificate"
  [[ "$(pem_lines "$f" "$RE_KEY_BEGIN")" == 0 && "$pem" != *"PRIVATE KEY"* ]] || refuse "$1: $f holds a private key: give the certificate alone"
  n="$(pem_lines "$f" "$RE_CERT_BEGIN")"
  [[ "$n" == 1 ]] || refuse "$1: $f must hold exactly one PEM certificate (it holds $n)"
  [[ "$(pem_lines "$f" "$RE_CERT_END")" == 1 ]] || refuse "$1: $f has no END CERTIFICATE line of its own"
  CERT_SUBJECT=""
  if [[ -n "$OPENSSL" ]]; then
    CERT_SUBJECT="$("$OPENSSL" x509 -in "$f" -noout -subject 2>/dev/null)" || refuse "$1: openssl can't read $f as a certificate"
    "$OPENSSL" x509 -in "$f" -noout -checkend 0 >/dev/null 2>&1 || refuse "$1: the certificate in $f has expired"
  fi
}
# One unencrypted PEM private key, and nothing else. Its text is never printed.
check_key() {
  local f="$2" pem n
  [[ -f "$f" && -r "$f" ]] || refuse "$1: no readable file at $f"
  pem="$(< "$f")"
  (( ${#pem} <= 65536 )) || refuse "$1: $f is larger than one private key"
  n="$(pem_lines "$f" "$RE_KEY_BEGIN")"
  [[ "$n" != 0 ]] || refuse "$1: $f holds no PEM private key"
  [[ "$(pem_lines "$f" "$RE_CERT_BEGIN")" == 0 ]] || refuse "$1: $f also holds a certificate: put the certificate in FRONT_TLS_CERT_PEM"
  [[ "$pem" != *ENCRYPTED* ]] || refuse "$1: the key in $f is encrypted: give it unencrypted (it goes to cert:///, which no script can read)"
  [[ "$n" == 1 ]] || refuse "$1: $f must hold exactly one PEM private key (it holds $n)"
  [[ "$(pem_lines "$f" "$RE_KEY_END")" == 1 ]] || refuse "$1: $f has no END line for its key"
  if [[ -n "$OPENSSL" ]]; then
    "$OPENSSL" pkey -in "$f" -noout >/dev/null 2>&1 || refuse "$1: openssl can't read $f as a private key"
  fi
}
# A gateway's own settings (LLM_SETTINGS or MCP_SETTINGS) as action parameter lines, in PARAMS.
params_of() {
  local var="$1" gw="$2" json rows k v re_text='^[ -~]+$'
  json="${!1}"; PARAMS=""
  [[ -n "$json" ]] || return 0
  rows="$(printf '%s' "$json" | jq -r 'if type != "object" then error("not an object") else to_entries[]
      | [.key, (.value | if type == "string" then . elif type == "number" or type == "boolean" then tostring
                         elif type == "null" then "" else error("not a value") end)] | @tsv end' 2>/dev/null)" \
    || refuse "$var: a JSON object of setting names and values (text, a number, true or false), as {\"applyDlpMasking\":\"true\"}"
  while IFS=$'\t' read -r k v; do
    [[ -n "$k" ]] || continue
    case "$k" in
      prismaAirsEndpoint) refuse "$var: prismaAirsEndpoint is the domain's own: set AIRS_ENDPOINT (the user agent adds the key for that host only)" ;;
      type) refuse "$var: type is each script's own leg here: leave it out" ;;
      airsDescriptions) refuse "$var: airsDescriptions is a JSON object, which an action parameter can't hold: set it in airs-config.json" ;;
    esac
    if [[ "$gw" == mcp && "$k" == apiFormat ]]; then refuse "$var: the MCP gateway's apiFormat is mcp (airs.cfg sets it)"; fi
    [[ "$NOT_IN_RELEASE" != *" $k "* ]] || refuse "$var: $k is not in this release"
    [[ "$GATEWAY_SETTINGS" == *" $k "* ]] || refuse "$var: $k is not a setting this release reads"
    [[ -n "$v" ]] || continue   # empty is unset: airs-config.json's value, or the default, stays
    [[ "$v" != your-* ]] || refuse "$var still holds example.env's placeholder in $k: put your value there"
    if [[ ! "$v" =~ $re_text || ${#v} -gt 1024 || "$v" == *'"'* || "$v" == *\\* || "$v" == *@@* ]]; then
      refuse "$var: the value of $k must be printable text without \" or \\ (up to 1,024 characters)"
    fi
    PARAMS+="  parameter \"$k\" \"$v\""$'\n'
  done <<< "$rows"
}

need DP_MGMT_URL "$DP_MGMT_URL"
parse_url DP_MGMT_URL "$DP_MGMT_URL" https
DP_MGMT_URL="$U_URL"; MGMT_PORT="${U_PORT:-443}"
need DP_USER "$DP_USER"
re_user='^[!-9;-~]+$'   # printable, with no space and no colon
[[ "$DP_USER" =~ $re_user && ${#DP_USER} -le 128 ]] || refuse "DP_USER: up to 128 printable characters, with no space or colon"
need DP_PASSWORD "$DP_PASSWORD"
re_pw='^[ -~]+$'
[[ "$DP_PASSWORD" =~ $re_pw && ${#DP_PASSWORD} -le 256 ]] || refuse "DP_PASSWORD: up to 256 printable ASCII characters"
re_domain='^[A-Za-z0-9][A-Za-z0-9_-]*$'
[[ "$DP_DOMAIN" =~ $re_domain && ${#DP_DOMAIN} -le 128 ]] || refuse "DP_DOMAIN: letters, digits, '_' and '-' only (up to 128)"
[[ "$DP_INSECURE_TLS" == true || "$DP_INSECURE_TLS" == false ]] || refuse "DP_INSECURE_TLS: true or false"

need AIRS_API_KEY "$AIRS_API_KEY"
re_key='^[!-~]+$'   # printable, with no space
if [[ ! "$AIRS_API_KEY" =~ $re_key || ${#AIRS_API_KEY} -lt 16 || ${#AIRS_API_KEY} -gt 512 || "$AIRS_API_KEY" == *://* ]]; then
  refuse "AIRS_API_KEY: not a Prisma AIRS key (16 to 512 printable characters with no spaces; this one has ${#AIRS_API_KEY}); nothing was sent"
fi
if [[ "$AIRS_ENDPOINT" == *://* ]]; then refuse "AIRS_ENDPOINT: the host name only, with no https://"; fi
re_endpoint='^service(-[a-z]{2}|-frmod)?\.api\.aisecurity\.paloaltonetworks\.com$'
[[ "$AIRS_ENDPOINT" =~ $re_endpoint ]] || refuse "AIRS_ENDPOINT: service.api.aisecurity.paloaltonetworks.com, or service-XX.api.aisecurity.paloaltonetworks.com for region XX (frmod for FedRAMP Moderate)"
KEY_PATTERN="https://$AIRS_ENDPOINT/*"   # the one URL pattern the user agent adds the key for, exactly
command -v jq >/dev/null || refuse "jq is not on PATH"

umask 077
WORK="$(mktemp -d "${TMPDIR:-/tmp}/airs-deploy.XXXXXX")" || refuse "Can't make a private temporary folder"
trap 'rm -rf "$WORK"' EXIT
trap 'exit 130' INT; trap 'exit 143' TERM; trap 'exit 129' HUP

step() { printf '\n== %s\n' "$*"; }
redact() {   # every printed text passes here: the key, the password and the credentials never reach the screen
  local s="$1"
  if (( ${#AIRS_API_KEY} >= 8 )); then s="${s//"$AIRS_API_KEY"/[the key]}"; fi
  if (( ${#DP_PASSWORD} >= 6 )); then s="${s//"$DP_PASSWORD"/[the password]}"; fi
  if [[ -n "$BASIC" ]]; then s="${s//"$BASIC"/[the credentials]}"; fi
  printf '%s' "$s"
}
ok()   { printf '  ok: %s\n' "$(redact "$*")"; }
note() { printf '  note: %s\n' "$(redact "$*")"; }
die()  { printf '  failed: %s\n' "$(redact "$*")" >&2; exit 1; }

# ----- DataPower's REST management interface: what both modes use --------------------------------------------------
connect() {   # curl's private credentials file and its arguments, for call
  local c
  for c in curl base64; do command -v "$c" >/dev/null || refuse "$c is not on PATH"; done
  BASE="$DP_MGMT_URL/mgmt"
  BASIC="$(printf '%s:%s' "$DP_USER" "$DP_PASSWORD" | base64 | tr -d '\r\n')"
  printf 'header = "Authorization: Basic %s"\n' "$BASIC" > "$WORK/curl.cfg"   # mode 600 (umask), read by curl -K
  CURL_ARGS=(-q -sS -K "$WORK/curl.cfg" -o "$WORK/reply" -w '%{http_code}' --connect-timeout 15 --max-time 300)
  if [[ "$DP_INSECURE_TLS" == true ]]; then CURL_ARGS+=(-k); fi
}
CODE=""
# call METHOD PATH [BODY]: one REST call. BODY, JSON text, goes on curl's standard input, never in an argument. Sets
# CODE; the reply is in $WORK/reply. No answer, or 401, ends the run.
call() {
  : > "$WORK/reply"
  if (( $# >= 3 )); then
    CODE="$(printf '%s' "$3" | curl "${CURL_ARGS[@]}" -X "$1" -H 'Content-Type: application/json' --data-binary @- "$BASE/$2" 2>"$WORK/curl.err")" || true
  else
    CODE="$(curl "${CURL_ARGS[@]}" -X "$1" "$BASE/$2" 2>"$WORK/curl.err")" || true
  fi
  [[ "$CODE" =~ ^[0-9]{3}$ ]] || CODE=000
  if [[ "$CODE" == 000 ]]; then
    local e=""; e="$(< "$WORK/curl.err")" || true; e="${e##*$'\n'}"
    die "no answer from $DP_MGMT_URL ($1 /mgmt/$2)${e:+: $e}"
  fi
  if [[ "$CODE" == 401 ]]; then die "DataPower refused DP_USER and DP_PASSWORD (HTTP 401)"; fi
  return 0
}
# The reply's error lines (DataPower's "error" member, and ExecConfig's script-log), one per line, redacted.
reply_errors() {
  local t=""
  t="$(jq -r '[(.error // empty), (."script-log" // empty)] | flatten | .[] | tostring | select(. != "")' "$WORK/reply" 2>/dev/null)" || t=""
  if [[ -z "$t" ]]; then t="$(< "$WORK/reply")" || t=""; t="${t:0:600}"; fi
  redact "$t"
}
fail_with_errors() {   # MESSAGE: the message, then the reply's error lines, indented
  local l
  printf '  failed: %s\n' "$(redact "$1")" >&2
  while IFS= read -r l; do [[ -z "$l" ]] || printf '    %s\n' "$l" >&2; done <<< "$(reply_errors)"
}
is2xx() { [[ "$CODE" =~ ^2[0-9][0-9]$ ]]; }
# upload STORE NAME FILE: FILE to cert:/// (STORE cert) or local:///airs/ (STORE local/airs) in the domain, made or
# replaced. The content goes base64-encoded in the body, so a key's text is never an argument either.
upload() {
  local body first
  body="$(base64 < "$3" | tr -d '\r\n' | jq -Rsc --arg n "$2" '{file: {name: $n, content: .}}')" || die "reading $3"
  call POST "filestore/$DP_DOMAIN/$1" "$body"
  is2xx && return 0
  [[ "$CODE" != 403 ]] || die "uploading $2: HTTP 403 ($DP_USER may not write the domain's files)"
  first="$CODE"
  call PUT "filestore/$DP_DOMAIN/$1/$2" "$body"
  is2xx || { fail_with_errors "uploading $2: HTTP $first, then HTTP $CODE"; exit 1; }
}
# policy_state: airs-ua's header policies, from the reply to a GET of it. "placeholder", or "key N" (a value of N
# characters), when it has exactly one and that one adds x-pan-token for KEY_PATTERN; else "count N", "pattern P",
# "header H", "empty" or "unreadable". The value itself never leaves jq.
policy_state() {
  jq -r --arg re "$KEY_PATTERN" --arg ph "$KEY_PLACEHOLDER" '
    [(.HTTPUserAgent.AddHeaderPolicies // []) | (if type == "array" then .[] else . end)] as $p
    | if ($p | length) != 1 then "count \($p | length)"
      elif $p[0].RegExp != $re then "pattern \($p[0].RegExp | tojson | .[0:200])"
      elif ($p[0].AddHeader | tostring | ascii_downcase) != "x-pan-token" then "header \($p[0].AddHeader | tojson | .[0:100])"
      elif ($p[0].AddValue | type) != "string" or $p[0].AddValue == "" then "empty"
      elif $p[0].AddValue == $ph then "placeholder"
      else "key \($p[0].AddValue | length)" end' "$WORK/reply" 2>/dev/null || printf 'unreadable'
}
policy_problem() {   # STATE: policy_state's answer, in words
  case "$1" in
    'count '*)   printf '%s header policies, where deploy.sh writes one' "${1#count }" ;;
    'pattern '*) printf 'a header policy for %s, where deploy.sh writes %s only' "${1#pattern }" "$KEY_PATTERN" ;;
    'header '*)  printf 'a header policy that adds %s, not x-pan-token' "${1#header }" ;;
    'key '*)     printf 'a key of %s characters' "${1#key }" ;;
    placeholder) printf "airs.cfg's placeholder" ;;
    empty)       printf 'a header policy with no value' ;;
    *)           printf 'a reply deploy.sh cannot read' ;;
  esac
}
# write_key MODE: AIRS_API_KEY into airs-ua's one header policy. MODE full: ExecConfig has just made the policy, with
# airs.cfg's placeholder; MODE key-only: an earlier run wrote a key into it. Only a policy that adds x-pan-token for
# KEY_PATTERN gets the key. Its value is replaced, the user agent PUT back, and the value's length read back.
write_key() {
  local mode="$1" state got body
  step "The key, in user agent $UA_NAME"
  call GET "config/$DP_DOMAIN/HTTPUserAgent/$UA_NAME"
  if [[ "$CODE" == 404 && "$mode" == key-only ]]; then
    die "domain $DP_DOMAIN has no user agent $UA_NAME (HTTP 404): run a full deploy first, without --key-only"
  fi
  [[ "$CODE" == 200 ]] || { fail_with_errors "reading user agent $UA_NAME: HTTP $CODE"; exit 1; }
  state="$(policy_state)"
  if [[ "$mode" == full ]]; then
    case "$state" in
      placeholder) ;;
      'key '*) die "user agent $UA_NAME, as ExecConfig made it, holds a key already, not airs.cfg's placeholder" ;;
      *) die "user agent $UA_NAME, as ExecConfig made it, holds $(policy_problem "$state")" ;;
    esac
  fi
  if [[ "$mode" == key-only ]]; then
    case "$state" in
      'key '*) ;;
      placeholder) die "user agent $UA_NAME still holds airs.cfg's placeholder: an earlier full run stopped before writing the key, and what it made is not saved; run a full deploy (without --key-only)" ;;
      'pattern '*) die "user agent $UA_NAME holds $(policy_problem "$state"): a new AIRS_ENDPOINT needs a full deploy, as airs-config.json names the host too" ;;
      *) die "user agent $UA_NAME holds $(policy_problem "$state"): a full deploy makes it afresh" ;;
    esac
  fi
  # The key reaches jq on its standard input and the policy comes from the reply file, so neither the new key nor the
  # value it replaces is in any argument. The reply file is emptied at once.
  body="$(printf '%s' "$AIRS_API_KEY" | jq -Rc --slurpfile r "$WORK/reply" --arg n "$UA_NAME" '. as $k
          | {HTTPUserAgent: {name: $n, mAdminState: "enabled", AddHeaderPolicies: [$r[0].HTTPUserAgent.AddHeaderPolicies
             | (if type == "array" then .[0] else . end) | .AddValue = $k]}}')" || die "building the user agent's body"
  : > "$WORK/reply"
  call PUT "config/$DP_DOMAIN/HTTPUserAgent/$UA_NAME" "$body"
  body=""
  is2xx || { fail_with_errors "writing the key into $UA_NAME: HTTP $CODE"; exit 1; }
  # Read back, lengths only: this reply holds the key, so nothing of it is printed.
  call GET "config/$DP_DOMAIN/HTTPUserAgent/$UA_NAME"
  [[ "$CODE" == 200 ]] || die "reading $UA_NAME back: HTTP $CODE"
  got="$(policy_state)"
  : > "$WORK/reply"
  [[ "$got" == "key ${#AIRS_API_KEY}" ]] || die "$UA_NAME does not read back with the key: it holds $(policy_problem "$got")"
  ok "written: $UA_NAME adds x-pan-token (${#AIRS_API_KEY} characters) to calls to https://$AIRS_ENDPOINT/ only"
}
save_in() {   # DOMAIN...: SaveConfig in each, in that order
  local d
  step "Saved configuration"
  for d in "$@"; do
    call POST "actionqueue/$d" '{"SaveConfig": {}}'
    is2xx || { fail_with_errors "SaveConfig in $d: HTTP $CODE"; exit 1; }
    ok "saved in $d"
  done
}
# objects_up NAME...: reads the object status, up to three times 2 s apart, until every NAME is up and enabled. PROBLEMS
# then holds a line for each one that is not, and is empty when all are.
objects_up() {
  local want i
  want="$(printf '%s\n' "$@" | jq -Rsc 'split("\n") | map(select(. != ""))')"
  PROBLEMS=""
  for (( i = 1; i <= 3; i++ )); do
    call GET "status/$DP_DOMAIN/ObjectStatus"
    is2xx || { fail_with_errors "reading the object status: HTTP $CODE"; exit 1; }
    PROBLEMS="$(jq -r --argjson want "$want" '((.ObjectStatus // []) | if type == "array" then . else [.] end) as $rows
        | $want[] as $n | [$rows[] | select(.Name == $n)] as $m
        | if ($m | length) == 0 then "\($n): missing"
          elif any($m[]; .OpState == "up" and .AdminState == "enabled") then empty
          else ($m[0] | "\(.Class // "?") \($n): \(.OpState // "?"), \(.AdminState // "?")\(if (.ErrorCode // "") != "" then " (\(.ErrorCode))" else "" end)")
          end' "$WORK/reply" 2>/dev/null)" || die "reading the object status: not the JSON DataPower sends"
    [[ -n "$PROBLEMS" ]] || return 0
    if (( i < 3 )); then sleep 2; fi
  done
  return 0
}

# ----- --key-only: a new key, written into the user agent an earlier run made; nothing else changes -----------------
if [[ "$KEY_ONLY" == yes ]]; then
  if [[ "$DRY_RUN" == yes ]]; then
    echo "Dry run (--key-only): the settings are checked, and nothing was sent to $DP_MGMT_URL."
    step "Settings"
    ok "DataPower $DP_MGMT_URL, domain $DP_DOMAIN, as $DP_USER"
    ok "Prisma AIRS host $AIRS_ENDPOINT, key of ${#AIRS_API_KEY} characters"
    step "Then"
    echo "  GET config/$DP_DOMAIN/HTTPUserAgent/$UA_NAME: its one header policy must add x-pan-token for $KEY_PATTERN"
    echo "  and hold a key already. The new key takes its place (PUT), and its length is read back; then a check that"
    echo "  $UA_NAME and $XMLMGR_NAME are up, and SaveConfig in $DP_DOMAIN. No upload, no ExecConfig: no gateway is made again."
    exit 0
  fi
  connect
  echo "Changing the key in $DP_MGMT_URL, domain $DP_DOMAIN, as $DP_USER: only user agent $UA_NAME changes (Prisma AIRS host $AIRS_ENDPOINT)"
  if [[ "$DP_INSECURE_TLS" == true ]]; then note "the management interface's certificate is not checked (DP_INSECURE_TLS=true)"; fi
  write_key key-only
  step "Object status"
  objects_up "$UA_NAME" "$XMLMGR_NAME"
  if [[ -n "$PROBLEMS" ]]; then
    printf '  failed: not up with the new key (nothing was saved, so a restart brings back the old one):\n' >&2
    while IFS= read -r l; do printf '    %s\n' "$(redact "$l")" >&2; done <<< "$PROBLEMS"
    exit 1
  fi
  ok "$UA_NAME and $XMLMGR_NAME are up"
  save_in "$DP_DOMAIN"
  step "Done"
  echo "  The new key is in user agent $UA_NAME, saved in $DP_DOMAIN. No other object was changed."
  exit 0
fi

# ----- the full install: every other setting, each checked before anything is sent ---------------------------------
need AIRS_PROFILE "$AIRS_PROFILE"
[[ "$AIRS_PROFILE" =~ $re_pw && ${#AIRS_PROFILE} -le 100 ]] || refuse "AIRS_PROFILE: up to 100 printable ASCII characters; for any other name use the profile's UUID"

need LLM_FRONT_PORT "$LLM_FRONT_PORT"
port_ok "$LLM_FRONT_PORT" || refuse "LLM_FRONT_PORT: a port from 1 to 65535"
need LLM_BACKEND_URL "$LLM_BACKEND_URL"
parse_url LLM_BACKEND_URL "$LLM_BACKEND_URL" "http https"
not_airs_host LLM_BACKEND_URL "$U_HOST"
LLM_BACKEND_URL="$U_URL"; LLM_SCHEME="$U_SCHEME"
MCP_SCHEME=""
if [[ -n "$MCP_BACKEND_URL" || -n "$MCP_FRONT_PORT" ]]; then
  [[ -n "$MCP_BACKEND_URL" && -n "$MCP_FRONT_PORT" ]] || refuse "MCP_FRONT_PORT and MCP_BACKEND_URL: set both for the MCP gateway, or neither"
  need MCP_FRONT_PORT "$MCP_FRONT_PORT"
  port_ok "$MCP_FRONT_PORT" || refuse "MCP_FRONT_PORT: a port from 1 to 65535"
  need MCP_BACKEND_URL "$MCP_BACKEND_URL"
  parse_url MCP_BACKEND_URL "$MCP_BACKEND_URL" "http https"
  not_airs_host MCP_BACKEND_URL "$U_HOST"
  MCP_BACKEND_URL="$U_URL"; MCP_SCHEME="$U_SCHEME"
  [[ "$MCP_FRONT_PORT" != "$LLM_FRONT_PORT" ]] || refuse "MCP_FRONT_PORT: the LLM gateway has port $LLM_FRONT_PORT already"
  [[ "$MCP_FRONT_PORT" != "$MGMT_PORT" ]] || refuse "MCP_FRONT_PORT: port $MGMT_PORT is the management interface's"
fi
[[ "$LLM_FRONT_PORT" != "$MGMT_PORT" ]] || refuse "LLM_FRONT_PORT: port $MGMT_PORT is the management interface's"

[[ "$FRONT_TLS" == true || "$FRONT_TLS" == false ]] || refuse "FRONT_TLS: true or false"
[[ "$LOG_TARGET" == file || "$LOG_TARGET" == none ]] || refuse "LOG_TARGET must be file or none, not $LOG_TARGET"
if [[ "$FRONT_TLS" == true ]]; then
  need FRONT_TLS_CERT_PEM "$FRONT_TLS_CERT_PEM"
  check_cert FRONT_TLS_CERT_PEM "$FRONT_TLS_CERT_PEM"; FRONT_SUBJECT="$CERT_SUBJECT"
  need FRONT_TLS_KEY_PEM "$FRONT_TLS_KEY_PEM"
  check_key FRONT_TLS_KEY_PEM "$FRONT_TLS_KEY_PEM"
  if [[ -n "$OPENSSL" ]]; then
    a="$("$OPENSSL" x509 -in "$FRONT_TLS_CERT_PEM" -noout -pubkey 2>/dev/null || true)"
    b="$("$OPENSSL" pkey -in "$FRONT_TLS_KEY_PEM" -pubout 2>/dev/null || true)"
    [[ -n "$a" && "$a" == "$b" ]] || refuse "FRONT_TLS_KEY_PEM: that key does not belong to the certificate in FRONT_TLS_CERT_PEM"
    unset a b
  fi
fi
need CA_AIRS_PEM "$CA_AIRS_PEM"
check_cert CA_AIRS_PEM "$CA_AIRS_PEM"; AIRS_CA_SUBJECT="$CERT_SUBJECT"
CA_BACKEND_UNUSED=no
if [[ "$LLM_SCHEME" == https || "$MCP_SCHEME" == https ]]; then
  [[ -n "$CA_BACKEND_PEM" ]] || refuse "Missing CA_BACKEND_PEM (an https backend needs the root certificate its certificate chains to)"
elif [[ -n "$CA_BACKEND_PEM" ]]; then
  CA_BACKEND_PEM=""; CA_BACKEND_UNUSED=yes                          # every backend is http: nothing to check it against
fi
BACKEND_CA_SUBJECT=""
if [[ -n "$CA_BACKEND_PEM" ]]; then
  need CA_BACKEND_PEM "$CA_BACKEND_PEM"
  check_cert CA_BACKEND_PEM "$CA_BACKEND_PEM"; BACKEND_CA_SUBJECT="$CERT_SUBJECT"
fi

params_of LLM_SETTINGS llm; LLM_PARAMS="$PARAMS"
params_of MCP_SETTINGS mcp; MCP_PARAMS="$PARAMS"
if [[ -n "$MCP_SETTINGS" && -z "$MCP_BACKEND_URL" ]]; then refuse "MCP_SETTINGS: there is no MCP gateway without MCP_BACKEND_URL"; fi
seconds_ok() { [[ "$1" =~ ^[1-9][0-9]{0,4}$ ]] && (( 10#$1 <= 86400 )); }
seconds_ok "$BACK_TIMEOUT" || refuse "BACK_TIMEOUT: whole seconds from 1 to 86400"
if [[ -z "$FRONT_TIMEOUT" ]]; then
  FRONT_TIMEOUT=$(( 10#$BACK_TIMEOUT + 60 )); (( FRONT_TIMEOUT <= 86400 )) || FRONT_TIMEOUT=86400
fi
seconds_ok "$FRONT_TIMEOUT" || refuse "FRONT_TIMEOUT: whole seconds from 1 to 86400"
# The size cap both MPGWs pin: whole KB, 1 MB to 1 GB, so a value meant in MB (25) or 0 (DataPower's "no
# limit") is refused rather than set.
re_kb='^[1-9][0-9]{3,6}$'
if [[ ! "$MAX_MESSAGE_KB" =~ $re_kb ]] || (( 10#$MAX_MESSAGE_KB < 1024 || 10#$MAX_MESSAGE_KB > 1048576 )); then
  refuse "MAX_MESSAGE_KB: whole kilobytes from 1024 to 1048576 (1 MB to 1 GB), as 25600 for 25 MB"
fi

# The files: next to this script (a package) or one folder up (the source tree).
case "${BASH_SOURCE[0]}" in */*) HERE="${BASH_SOURCE[0]%/*}" ;; *) HERE=. ;; esac
HERE="$(cd "$HERE" && pwd)"
SRC=""
for d in "$HERE/src" "$HERE/../src"; do
  if [[ -f "$d/config/airs.cfg" ]]; then SRC="$(cd "$d" && pwd)"; break; fi
done
[[ -n "$SRC" ]] || refuse "No src/config/airs.cfg next to deploy.sh, or one folder up"
CFG="$SRC/config/airs.cfg"; GS="$SRC/gatewayscript"
[[ -f "$GS/airs-config.json" ]] || refuse "Missing $GS/airs-config.json"
SCRIPTS=()
re_js='^[A-Za-z0-9._-]+\.js$'
for f in "$GS"/*.js; do
  [[ -f "$f" ]] || continue
  [[ "${f##*/}" =~ $re_js ]] || refuse "$f: a script name of letters, digits, '.', '_' and '-' only"
  SCRIPTS+=("$f")
done

# ----- airs.cfg: rendered here, so a mistake stops the run before anything is sent ----------------------------------
cond() {   # NAME: 0 when the airs.cfg condition holds, 1 when it doesn't, 2 for a name airs.cfg can't use
  case "$1" in
    front-tls)  [[ "$FRONT_TLS" == true ]] ;;
    backend-ca) [[ -n "$CA_BACKEND_PEM" ]] ;;
    llm-https)  [[ "$LLM_SCHEME" == https ]] ;;
    mcp)        [[ -n "$MCP_BACKEND_URL" ]] ;;
    mcp-https)  [[ "$MCP_SCHEME" == https ]] ;;
    *) return 2 ;;
  esac
}
# render MODE < airs.cfg: MODE run keeps the sections that apply and fills every placeholder; MODE all keeps every
# section and fills nothing (only to list the objects airs.cfg can make). Values that go in here hold no ", \ or &.
render() {
  local mode="$1" line t name neg rc n=0 skip=0 depth=0 started=no
  while IFS= read -r line || [[ -n "$line" ]]; do
    n=$((n + 1))
    t="${line#"${line%%[![:space:]]*}"}"
    case "$t" in
      '#@if '*)
        name="${t#\#@if }"; neg=no; depth=$((depth + 1))
        if [[ "$name" == '!'* ]]; then neg=yes; name="${name#!}"; fi
        rc=0; cond "$name" || rc=$?
        (( rc != 2 )) || refuse "airs.cfg line $n: no condition called $name"
        if (( skip > 0 )); then skip=$((skip + 1)); continue; fi
        if [[ "$mode" == run ]] && [[ ( $rc == 0 && $neg == yes ) || ( $rc == 1 && $neg == no ) ]]; then skip=1; fi
        continue ;;
      '#@end')
        (( depth > 0 )) || refuse "airs.cfg line $n: #@end without #@if"
        depth=$((depth - 1)); if (( skip > 0 )); then skip=$((skip - 1)); fi
        continue ;;
      '#'*) continue ;;
    esac
    (( skip == 0 )) || continue
    if [[ "$t" == @@LLM_PARAMETERS@@ || "$t" == @@MCP_PARAMETERS@@ ]]; then
      if [[ "$mode" == run && "$t" == @@LLM_PARAMETERS@@ ]]; then printf '%s' "$LLM_PARAMS"; fi
      if [[ "$mode" == run && "$t" == @@MCP_PARAMETERS@@ ]]; then printf '%s' "$MCP_PARAMS"; fi
      continue
    fi
    if [[ "$mode" == run ]]; then
      line="${line//@@AIRS_HOST@@/$AIRS_ENDPOINT}"
      line="${line//@@KEY_PLACEHOLDER@@/$KEY_PLACEHOLDER}"
      line="${line//@@LLM_FRONT_PORT@@/$LLM_FRONT_PORT}"
      line="${line//@@LLM_BACKEND_URL@@/$LLM_BACKEND_URL}"
      line="${line//@@MCP_FRONT_PORT@@/$MCP_FRONT_PORT}"
      line="${line//@@MCP_BACKEND_URL@@/$MCP_BACKEND_URL}"
      line="${line//@@BACK_TIMEOUT@@/$BACK_TIMEOUT}"
      line="${line//@@FRONT_TIMEOUT@@/$FRONT_TIMEOUT}"
      line="${line//@@MAX_MESSAGE_KB@@/$MAX_MESSAGE_KB}"
      [[ "$line" != *@@* ]] || refuse "airs.cfg line $n: a placeholder deploy.sh doesn't know: $t"
    fi
    if [[ "$started" == no && -z "$t" ]]; then continue; fi
    started=yes
    printf '%s\n' "$line"
  done
  (( depth == 0 )) || refuse "airs.cfg: #@if without #@end"
}
# objects FILE: one "type name crypto" line per object FILE makes, in order (crypto 1: inside the crypto block).
objects() {
  local line in_crypto=0 re_top='^([a-z][a-z-]*) "([A-Za-z0-9._-]+)"$'
  local re_crypto='^  (certificate|key|idcred|valcred|ssl-client|ssl-server) "([A-Za-z0-9._-]+)"( "[^"]+")*$'
  while IFS= read -r line || [[ -n "$line" ]]; do
    if (( in_crypto )); then
      if [[ "$line" == exit ]]; then in_crypto=0
      elif [[ "$line" =~ $re_crypto ]]; then printf '%s %s 1\n' "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}"; fi
    elif [[ "$line" == crypto ]]; then in_crypto=1
    elif [[ "$line" =~ $re_top ]]; then printf '%s %s 0\n' "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}"; fi
  done < "$1"
}
render run < "$CFG" > "$WORK/create.cfg"
render all < "$CFG" > "$WORK/all.cfg"
first=""; while IFS= read -r first; do [[ -z "$(trim "$first")" ]] || break; done < "$WORK/create.cfg"
[[ "$first" != top* ]] || refuse "airs.cfg: ExecConfig refuses a file that starts with 'top; co'"
objects "$WORK/all.cfg" > "$WORK/all.objects"
objects "$WORK/create.cfg" > "$WORK/made.objects"
ALL_T=(); ALL_N=(); ALL_C=(); MADE=()
while read -r t n c; do
  for x in ${ALL_N[@]+"${ALL_N[@]}"}; do [[ "$x" != "$n" ]] || refuse "airs.cfg makes two objects called $n"; done
  ALL_T+=("$t"); ALL_N+=("$n"); ALL_C+=("$c")
done < "$WORK/all.objects"
while read -r t n c; do MADE+=("$n"); done < "$WORK/made.objects"
(( ${#MADE[@]} > 0 )) || refuse "airs.cfg makes no objects"
# Each script airs.cfg names must be here, in local:///airs/.
re_loc='^ +gatewayscript-location (.*)$'
while IFS= read -r line; do
  if [[ "$line" =~ $re_loc ]]; then
    loc="${BASH_REMATCH[1]}"
    [[ "$loc" == local:///airs/* ]] || refuse "airs.cfg names a script outside local:///airs/: $loc"
    [[ -f "$GS/${loc#local:///airs/}" ]] || refuse "Missing $GS/${loc#local:///airs/} (airs.cfg runs it)"
  fi
done < "$WORK/create.cfg"
# airs-config.json, with this domain's Prisma AIRS host and profile (the names airs-core.js reads).
jq --arg ep "$AIRS_ENDPOINT" --arg p "$AIRS_PROFILE" \
   'if type == "object" then .prismaAirsEndpoint = $ep | .currentProfile = $p else error("not an object") end' \
   "$GS/airs-config.json" > "$WORK/airs-config.json" 2>/dev/null || refuse "$GS/airs-config.json: not a JSON object"
# A name there that is no setting would make the scripts refuse every request. A name that starts with _ is a comment.
while IFS= read -r k; do
  case "$k" in
    _*|prismaAirsEndpoint|airsDescriptions) ;;
    type) refuse "airs-config.json: type is each script's own leg: leave it out" ;;
    *) [[ "$GATEWAY_SETTINGS" == *" $k "* ]] || refuse "airs-config.json: $k is not a setting this release reads" ;;
  esac
done < <(jq -r 'keys_unsorted[]' "$WORK/airs-config.json")

FRONT_KIND=http; if [[ "$FRONT_TLS" == true ]]; then FRONT_KIND=https; fi
GATEWAYS=("airs-llm: $FRONT_KIND on port $LLM_FRONT_PORT, to $LLM_BACKEND_URL")
if [[ -n "$MCP_BACKEND_URL" ]]; then GATEWAYS+=("airs-mcp: $FRONT_KIND on port $MCP_FRONT_PORT, to $MCP_BACKEND_URL"); fi
SIZE_NOTE="A request or reply over $MAX_MESSAGE_KB KB (MAX_MESSAGE_KB) gets the error rule's answer, on either gateway."

if [[ "$DRY_RUN" == yes ]]; then
  echo "Dry run: the settings are checked, and nothing was sent to $DP_MGMT_URL."
  step "Settings"
  ok "DataPower $DP_MGMT_URL, domain $DP_DOMAIN, as $DP_USER"
  if [[ "$CA_BACKEND_UNUSED" == yes ]]; then note "CA_BACKEND_PEM is not used: every backend is http"; fi
  ok "Prisma AIRS host $AIRS_ENDPOINT, profile $AIRS_PROFILE, key of ${#AIRS_API_KEY} characters"
  for g in "${GATEWAYS[@]}"; do ok "$g"; done
  ok "CA_AIRS_PEM ${AIRS_CA_SUBJECT:-$CA_AIRS_PEM}"
  if [[ -n "$CA_BACKEND_PEM" ]]; then ok "CA_BACKEND_PEM ${BACKEND_CA_SUBJECT:-$CA_BACKEND_PEM}"; fi
  if [[ "$FRONT_TLS" == true ]]; then ok "FRONT_TLS_CERT_PEM ${FRONT_SUBJECT:-$FRONT_TLS_CERT_PEM}, with its key"; fi
  step "airs.cfg, as ExecConfig would run it (a later run first removes the objects of these names the domain holds)"
  while IFS= read -r line; do printf '%s\n' "$line"; done < "$WORK/create.cfg"
  step "airs-config.json, as it would be uploaded"
  while IFS= read -r line; do printf '%s\n' "$line"; done < "$WORK/airs-config.json"
  step "Then"
  echo "  The key goes into user agent $UA_NAME over REST after ExecConfig; then FlushStylesheetCache, a check that these"
  if [[ "$LOG_TARGET" == file ]]; then MADE+=(airs-log); fi
  echo "  ${#MADE[@]} objects are up: ${MADE[*]}"
  if [[ "$DP_DOMAIN" == default ]]; then
    echo "  and SaveConfig in default; nothing is saved if one is not up"
  else
    echo "  and SaveConfig in $DP_DOMAIN, and in default too when DataPower reports the domain's definition there as not saved"
    echo "  or that state can't be read; nothing is saved if one is not up"
  fi
  echo "  $SIZE_NOTE"
  exit 0
fi

# ----- DataPower ---------------------------------------------------------------------------------------------------
connect

echo "Deploying to $DP_MGMT_URL, domain $DP_DOMAIN, as $DP_USER (profile $AIRS_PROFILE, Prisma AIRS host $AIRS_ENDPOINT)"
if [[ "$DP_INSECURE_TLS" == true ]]; then note "the management interface's certificate is not checked (DP_INSECURE_TLS=true)"; fi
if [[ "$CA_BACKEND_UNUSED" == yes ]]; then note "CA_BACKEND_PEM is not used: every backend is http"; fi

step "Domain $DP_DOMAIN"
call GET "config/default/Domain/$DP_DOMAIN"
if [[ "$CODE" == 200 ]]; then
  ok "it exists"
elif [[ "$CODE" == 404 ]]; then
  call POST config/default/Domain "$(jq -nc --arg d "$DP_DOMAIN" '{Domain: {name: $d, mAdminState: "enabled", NeighborDomain: ["default"]}}')"
  is2xx || { fail_with_errors "making it: HTTP $CODE"; exit 1; }
  ready=no
  for (( i = 1; i <= 30; i++ )); do
    call GET "filestore/$DP_DOMAIN/local"
    if [[ "$CODE" == 200 ]]; then ready=yes; break; fi
    sleep 2
  done
  [[ "$ready" == yes ]] || die "the new domain's files did not answer within a minute (last HTTP $CODE)"
  ok "made, with NeighborDomain default"
else
  fail_with_errors "reading it: HTTP $CODE"; exit 1
fi

step "Certificates, to cert:///"
upload cert airs-ca-airs.pem "$CA_AIRS_PEM"; ok "airs-ca-airs.pem, from CA_AIRS_PEM"
if [[ -n "$CA_BACKEND_PEM" ]]; then upload cert airs-ca-backend.pem "$CA_BACKEND_PEM"; ok "airs-ca-backend.pem, from CA_BACKEND_PEM"; fi
if [[ "$FRONT_TLS" == true ]]; then
  upload cert airs-front.pem "$FRONT_TLS_CERT_PEM"; ok "airs-front.pem, from FRONT_TLS_CERT_PEM"
  upload cert airs-front.key "$FRONT_TLS_KEY_PEM"; ok "airs-front.key, from FRONT_TLS_KEY_PEM"
fi

step "Scripts and settings, to local:///airs/"
call GET "filestore/$DP_DOMAIN/local/airs"
if [[ "$CODE" == 404 ]]; then
  call POST "filestore/$DP_DOMAIN/local" '{"directory": {"name": "airs"}}'
  is2xx || { fail_with_errors "making local:///airs/: HTTP $CODE"; exit 1; }
  ok "local:///airs/ made"
elif [[ "$CODE" != 200 ]]; then
  fail_with_errors "reading local:///airs/: HTTP $CODE"; exit 1
fi
upload local/airs airs-config.json "$WORK/airs-config.json"; ok "airs-config.json (Prisma AIRS host and profile set)"
for f in ${SCRIPTS[@]+"${SCRIPTS[@]}"}; do upload local/airs "${f##*/}" "$f"; ok "${f##*/}"; done

step "Objects, with ExecConfig"
call GET "status/$DP_DOMAIN/ObjectStatus"
is2xx || { fail_with_errors "reading the object status: HTTP $CODE"; exit 1; }
EXISTING="$(jq -r '(.ObjectStatus // []) | (if type == "array" then .[] else . end) | .Name // empty' "$WORK/reply" 2>/dev/null)" \
  || die "reading the object status: not the JSON DataPower sends"
has() { [[ $'\n'"$EXISTING"$'\n' == *$'\n'"$1"$'\n'* ]]; }
# Objects an earlier run made are removed first, one REST DELETE each, newest first, so nothing is removed while another
# object names it. Measured on DataPower: `no` lines in the same ExecConfig file as the new objects fail ("Cannot be
# deleted. In use by ..."), because a removal inside one file doesn't free what the removed object named.
rest_class() {   # CLI keyword, or DataPower's own name for the class in a 409's "In use by" (xmlmgr, measured) -> REST class
  case "$1" in
    mpgw) echo MultiProtocolGateway ;; stylepolicy) echo StylePolicy ;; rule) echo StylePolicyRule ;;
    action) echo StylePolicyAction ;; matching) echo Matching ;; source-https) echo HTTPSSourceProtocolHandler ;;
    source-http) echo HTTPSourceProtocolHandler ;; xml-manager|xmlmgr) echo XMLManager ;; user-agent) echo HTTPUserAgent ;;
    ssl-server) echo SSLServerProfile ;; idcred) echo CryptoIdentCred ;; certificate) echo CryptoCertificate ;;
    key) echo CryptoKey ;; ssl-client) echo SSLClientProfile ;; valcred) echo CryptoValCred ;;
    *) return 1 ;;
  esac
}
# in_use_users: the "In use by:" part of the reply's error lines ("class(name)", one or more), or nothing.
in_use_users() {
  local l
  while IFS= read -r l; do
    if [[ "$l" == *"In use by:"* ]]; then printf '%s' "${l#*In use by:}"; return 0; fi
  done <<< "$(reply_errors)"
  return 0
}
# gone_users USERS: true when every object USERS names is of a class deploy.sh makes and is gone from the domain's
# configuration (GET answers 404), so DataPower holds it only until its open connections close. Any other user is a
# reference that stays. Overwrites the reply and CODE.
gone_users() {
  local rest="$1" re='([A-Za-z-]+)\(([^()]+)\)(.*)$' cls c n any=no
  while [[ "$rest" =~ $re ]]; do
    c="${BASH_REMATCH[1]}"; n="${BASH_REMATCH[2]}"; rest="${BASH_REMATCH[3]}"
    cls="$(rest_class "$c")" || return 1
    call GET "config/$DP_DOMAIN/$cls/$n"
    [[ "$CODE" == 404 ]] || return 1
    any=yes
  done
  [[ "$any" == yes ]]
}
replaced=()
for (( i = ${#ALL_N[@]} - 1; i >= 0; i-- )); do   # newest first
  has "${ALL_N[$i]}" || continue
  cls="$(rest_class "${ALL_T[$i]}")" || die "no REST class known for ${ALL_T[$i]} (deploy.sh's list)"
  # DataPower frees a removed object's references only when nothing holds them: a removed TLS client profile stays in
  # use while back-side connections opened with it are still pooled (measured: a valcred refused with 409 "In use by
  # ssl-client(airs-tls)" for about three minutes after Bedrock traffic, although airs-tls was gone; DataPower closes
  # idle back-side connections after 180 seconds by default). So a 409 whose users are all gone from the configuration
  # is tried again, once a second, for up to 240 seconds; a 409 from a user that is still there stops the run at once.
  waited=no
  for (( try = 1; try <= 240; try++ )); do
    call DELETE "config/$DP_DOMAIN/$cls/${ALL_N[$i]}"
    [[ "$CODE" == 409 ]] || break
    reply409="$(< "$WORK/reply")"; users="$(in_use_users)"; users="${users#"${users%%[! ]*}"}"
    if ! gone_users "$users"; then printf '%s' "$reply409" > "$WORK/reply"; CODE=409; break; fi
    printf '%s' "$reply409" > "$WORK/reply"; CODE=409
    if [[ "$waited" == no ]] && (( try >= 5 )); then
      note "${ALL_T[$i]} ${ALL_N[$i]} is still held by ${users:-an object}, which is gone; DataPower lets go when its open connections close (up to about 3 minutes): waiting"
      waited=yes
    fi
    sleep 1
  done
  if ! is2xx && [[ "$CODE" != 404 ]]; then
    fail_with_errors "removing ${ALL_T[$i]} ${ALL_N[$i]} from an earlier run: HTTP $CODE"
    echo "  The running configuration may lack some objects now; nothing was saved: a restart brings back the saved objects," >&2
    echo "  which then run the scripts, settings and certificates this run uploaded." >&2
    exit 1
  fi
  replaced+=("${ALL_N[$i]}")
done
while IFS= read -r line; do printf '%s\n' "$line"; done < "$WORK/create.cfg" > "$WORK/airs.cfg"   # bash only: no cp
if (( ${#replaced[@]} > 0 )); then ok "${#replaced[@]} objects from an earlier run removed first (REST, newest first): ${replaced[*]}"; fi
upload local/airs airs.cfg "$WORK/airs.cfg"
call POST "actionqueue/$DP_DOMAIN" '{"ExecConfig": {"URL": "local:///airs/airs.cfg"}}'
if ! is2xx || [[ -n "$(jq -r '.error // empty | tostring' "$WORK/reply" 2>/dev/null || true)" ]]; then
  fail_with_errors "ExecConfig of local:///airs/airs.cfg: HTTP $CODE"
  echo "  The running configuration may hold part of airs.cfg; nothing was saved: a restart brings back the saved objects," >&2
  echo "  which then run the scripts, settings and certificates this run uploaded." >&2
  echo "  Fix the line above, then run deploy.sh again." >&2
  exit 1
fi
ok "${#MADE[@]} objects made ($(jq -r '.ExecConfig // "done" | tostring' "$WORK/reply" 2>/dev/null || echo "done"))"
log="$(jq -r '."script-log" // empty | if type == "array" then .[] else tostring end' "$WORK/reply" 2>/dev/null || true)"
if [[ -n "$log" ]]; then
  while IFS= read -r l; do [[ -z "$l" ]] || note "ExecConfig: $l"; done <<< "$log"
fi

write_key full

# The scripts' log lines: GatewayScript console messages (category gatewayscript-user) at info level. DataPower's own
# default log takes errors only, so without this target the allow and pass lines never appear. One PUT, so a later run
# replaces it. LOG_TARGET=none leaves logging to you (subscribe your own target to gatewayscript-user at info).
if [[ "$LOG_TARGET" == file ]]; then
  step "Log target"
  MADE+=(airs-log)                       # its status is checked below with the others
  call PUT "config/$DP_DOMAIN/LogTarget/airs-log" '{"LogTarget": {"name": "airs-log", "mAdminState": "enabled", "Type": "file", "Format": "text", "Size": 10000, "LocalFile": "logtemp:///airs-scan.log", "ArchiveMode": "rotate", "Rotate": 3, "LogEvents": {"Class": "gatewayscript-user", "Priority": "info"}}}'
  is2xx || { fail_with_errors "making log target airs-log: HTTP $CODE"; exit 1; }
  ok "airs-log: the scripts' lines (gatewayscript-user, info) to logtemp:///airs-scan.log, 3 files of 10 MB"
fi

step "Script cache"
call POST "actionqueue/$DP_DOMAIN" "{\"FlushStylesheetCache\": {\"XMLManager\": \"$XMLMGR_NAME\"}}"
is2xx || { fail_with_errors "FlushStylesheetCache: HTTP $CODE"; exit 1; }
ok "flushed for XML manager $XMLMGR_NAME"

step "Object status"
objects_up "${MADE[@]}"
if [[ -n "$PROBLEMS" ]]; then
  printf '  failed: not every object is up (nothing was saved: a restart brings back the saved objects, with the files this run uploaded):\n' >&2
  while IFS= read -r l; do printf '    %s\n' "$(redact "$l")" >&2; done <<< "$PROBLEMS"
  echo "  Fix what the lines above name (DataPower's log in domain $DP_DOMAIN says more), then run deploy.sh again." >&2
  exit 1
fi
ok "all ${#MADE[@]} objects are up"

# The domain, so a restart keeps this run. The domain's own definition lives in default: default is saved too when
# DataPower reports that definition as not saved there (ConfigState "new" right after it is made, measured), as after
# a run that made the domain and stopped before saving. A definition already saved leaves default alone, so the run
# never saves someone else's unsaved change there. When the state can't be read, default is saved, as before.
SAVE_IN=("$DP_DOMAIN")
if [[ "$DP_DOMAIN" != default ]]; then
  call GET "status/default/ObjectStatus"
  dstate=""
  if is2xx; then
    dstate="$(jq -r --arg d "$DP_DOMAIN" '((.ObjectStatus // []) | if type == "array" then . else [.] end)
        | map(select(.Class == "Domain" and .Name == $d)) | (.[0].ConfigState // "")' "$WORK/reply" 2>/dev/null)" || dstate=""
  fi
  if [[ "$dstate" != saved ]]; then
    SAVE_IN+=(default)
    note "domain $DP_DOMAIN's definition in default is ${dstate:-of unknown state}: default is saved too"
  fi
fi
save_in "${SAVE_IN[@]}"

step "Done"
for g in "${GATEWAYS[@]}"; do echo "  $g"; done
echo "  $SIZE_NOTE"
echo "  The key is in user agent $UA_NAME: anyone who can read domain $DP_DOMAIN's configuration can read it."
echo "  A new key later: ./deploy.sh --env-file=FILE --key-only (only $UA_NAME changes, with no ExecConfig)."
