#!/usr/bin/env bash
# Offline tests of the policy fragment. usage: ./run-tests.sh [fragment file]
# Needs Python 3.9 or newer and the .NET SDK 8 or newer. No Azure, no Prisma AIRS, no key. The first run downloads Newtonsoft.Json from NuGet.
set -euo pipefail
H="$(cd "$(dirname "$0")" && pwd)"; V="$(cd "$H/.." && pwd)"; FRAGMENT="${1:-$V/panw-airs-scan-v3}"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
command -v dotnet >/dev/null || { echo "The .NET SDK is missing: https://dotnet.microsoft.com/download" >&2; exit 2; }
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT

build() {   # build <name> <files of the policies>: compiles their C# expressions
  mkdir -p "$W/$1"; cp "$H/bench/Run.cs" "$W/$1/"
  sed "s#<TargetFramework>[^<]*<#<TargetFramework>net$(dotnet --version | cut -d. -f1).0<#" "$H/bench/Bench.csproj" > "$W/$1/Bench.csproj"   # the version that is installed
  python3 "$H/bench/gen.py" "$W/$1/Expr.g.cs" "${@:2}"
  dotnet build "$W/$1" -c Release -o "$W/$1/out" -v quiet --nologo > "$W/$1/log" 2>&1 || { grep "error" "$W/$1/log" | sort -u | head -20; exit 1; }
}
xml() { python3 "$H/bench/toxml.py" "$1" "$2"; }   # the runner needs well-formed XML

xml "$FRAGMENT" "$W/scan.xml"
build fragment "$W/scan.xml"
echo "== what the fragment has to do, case by case"
python3 "$H/cases.py" cases "$W/cases.json"
dotnet "$W/fragment/out/Bench.dll" "$W/cases.json" "$W/cases.out" panw-airs-scan="$W/scan.xml"
python3 "$H/cases.py" check "$W/cases.out"
echo "== what went on with a mask is read once more: no card may be found in it"
python3 "$H/cases.py" again "$W/cases.out" "$W/again.json"
dotnet "$W/fragment/out/Bench.dll" "$W/again.json" "$W/again.out" panw-airs-scan="$W/scan.xml"
python3 "$H/cases.py" check-again "$W/again.out"
echo "== 1,000 random requests, replies and streams: exactly the original, with X's in the places of the cards"
python3 "$H/random_masks.py" cases 1 1000 "$W/random.json"
dotnet "$W/fragment/out/Bench.dll" "$W/random.json" "$W/random.out" panw-airs-scan="$W/scan.xml"
python3 "$H/random_masks.py" check "$W/random.json" "$W/random.out"
echo "== a marker in every text field of typical requests and replies"
python3 "$H/leaves.py" cases "$W/leaves.json"
dotnet "$W/fragment/out/Bench.dll" "$W/leaves.json" "$W/leaves.out" panw-airs-scan="$W/scan.xml"
python3 "$H/leaves.py" check "$W/leaves.json" "$W/leaves.out" 0
echo "== the example policies, also with OAuth"
xml "$V/panw-airs-oauth-v1.0.1" "$W/oauth.xml"
for p in policy-example policy-oauth-example; do
  xml "$V/../$p" "$W/$p.xml"
  build "$p" "$W/scan.xml" "$W/oauth.xml" "$W/$p.xml"
  python3 "$H/policies.py" cases "$p" "$W/$p.json"
  dotnet "$W/$p/out/Bench.dll" "$W/$p.json" "$W/$p.out" panw-airs-scan="$W/scan.xml" panw-airs-oauth="$W/oauth.xml" policy="$W/$p.xml"
  python3 "$H/policies.py" check "$p" "$W/$p.out"
done
echo "== all tests passed"
