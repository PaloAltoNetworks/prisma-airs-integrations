#!/usr/bin/env python3
"""
Attach the Prisma AIRS interceptor to an existing Amazon Bedrock AgentCore Gateway, keeping every other setting.

UpdateGateway replaces a gateway's whole configuration: a field the call leaves out is reset. So this script reads
the gateway, copies every field the UpdateGateway API accepts (the list comes from the service model of the installed
AWS SDK), merges the interceptor into the REQUEST and RESPONSE points, and prints the change. Nothing is written
without --apply. With --apply the script waits until the gateway is READY again, reads it back and checks that every
other field is unchanged.

A field that the installed SDK does not know cannot be copied: its parser drops it from GetGateway's answer, and
UpdateGateway would then reset it. So the script also reads GetGateway's raw answer, and when the gateway holds a
setting the SDK's model does not know (at any depth), it names it and writes nothing (exit 2): upgrade boto3 and run
again. --force writes anyway, without those settings, and reports whether the gateway still holds them afterwards.

A gateway holds at most one REQUEST and one RESPONSE interceptor. If a slot the interceptor needs holds another
function, the script changes nothing: such interceptors often do authorization or token exchange. Rebuild that
function with wrap() from prisma_airs_gateway.py instead, so the scan runs around its code in the same slot.

The RESPONSE point is attached in BUFFERED mode: the gateway holds each reply, streams included, until the scan has
answered, so a block lands before the client reads anything (streamed replies then reach the client at once, not
live). --request-only attaches the REQUEST point alone, and streams stay live: what a model or a target receives
through the gateway is still scanned before it reads it, but replies are not scanned. Model replies, agent replies,
MCP tool results and the tool calls a model writes are then not scanned at the gateway (an MCP tool result is scanned
only if the agent sends it on to a model through the gateway's inference routes). After --apply the script checks
that the RESPONSE point is BUFFERED and that no payload filter leaves the response body out of what the interceptor
receives.

usage:
  python3 deploy/attach.py --gateway GATEWAY_ID --function-arn FUNCTION_ARN [--identity iam|jwt-sub]
                           [--request-only] [--apply] [--force]
  python3 deploy/attach.py --gateway GATEWAY_ID --function-arn FUNCTION_ARN --detach [--apply] [--force]

AWS credentials and region come from the standard AWS environment (AWS_PROFILE, AWS_REGION), or --profile, --region.
"""
import argparse
import difflib
import json
import sys
import time

POINTS = ("REQUEST", "RESPONSE")
FIELD = "interceptorConfigurations"
FAILED = ("UPDATE_UNSUCCESSFUL", "FAILED", "DELETING")
REQUEST_ONLY = ("With --request-only the interceptor runs on the REQUEST point only: what a model or a target "
                "receives through the gateway is still scanned before it reads it, but replies are not scanned. Model "
                "replies, agent replies, MCP tool results and the tool calls a model writes are then not scanned at "
                "the gateway and reach clients as they are (streamed replies live); an MCP tool result is scanned only "
                "if the agent sends it on to a model through the gateway's inference routes.")


def project(value, shape):
    """value with only what the input shape accepts, member by member, at every depth."""
    if shape is None or value is None:
        return value
    kind = shape.type_name
    if kind == "structure" and isinstance(value, dict):
        return {k: project(v, shape.members[k]) for k, v in value.items() if k in shape.members and v is not None}
    if kind == "list" and isinstance(value, list):
        return [project(v, shape.member) for v in value]
    if kind == "map" and isinstance(value, dict):
        return {k: project(v, shape.value) for k, v in value.items()}
    return value


def unknown_members(value, shape, path=""):
    """The paths of the members of a raw JSON value that the shape does not know, at every depth (null ones aside)."""
    found = []
    if shape is None:
        return found
    kind = shape.type_name
    if kind == "structure" and isinstance(value, dict):
        names = {member.serialization.get("name", name): name for name, member in shape.members.items()}
        for key, item in value.items():
            where = "%s.%s" % (path, key) if path else key
            if key not in names:
                if item is not None:
                    found.append(where)
            else:
                found += unknown_members(item, shape.members[names[key]], where)
    elif kind == "list" and isinstance(value, list):
        for i, item in enumerate(value):
            found += unknown_members(item, shape.member, "%s[%d]" % (path, i))
    elif kind == "map" and isinstance(value, dict):
        for key, item in value.items():
            found += unknown_members(item, shape.value, "%s.%s" % (path, key))
    return found


def read_gateway(client, gateway_id):
    """(the gateway as the SDK parsed it, the settings in GetGateway's raw answer that the SDK's model does not know),
    the second None when the raw answer could not be read."""
    raw = []

    def keep(http_response=None, **_):
        try:
            raw.append(json.loads(http_response.content))
        except Exception:
            raw.append(None)
    event = "after-call.%s.GetGateway" % client.meta.service_model.service_id.hyphenize()
    client.meta.events.register(event, keep)
    try:
        gateway = client.get_gateway(gatewayIdentifier=gateway_id)
    finally:
        client.meta.events.unregister(event, keep)
    if not raw or not isinstance(raw[-1], dict):
        return gateway, None
    return gateway, unknown_members(raw[-1], client.meta.service_model.operation_model("GetGateway").output_shape)


def update_request(gateway, client):
    """The UpdateGateway parameters that leave the gateway exactly as get_gateway describes it."""
    shape = client.meta.service_model.operation_model("UpdateGateway").input_shape
    params = project(gateway, shape)
    params["gatewayIdentifier"] = gateway["gatewayId"]
    if not params.get(FIELD):
        params.pop(FIELD, None)
    return params


def function_of(entry):
    arn = ((entry.get("interceptor") or {}).get("lambda") or {}).get("arn") if isinstance(entry, dict) else None
    return arn if isinstance(arn, str) else None


def same_function(a, b):
    """True for two ARNs of one function, whatever version or alias qualifies them."""
    return a.split(":")[:7] == b.split(":")[:7]


def points_of(request_only):
    return ("REQUEST",) if request_only else POINTS


def ours(function_arn, identity, request_only=False):
    entry = {"interceptor": {"lambda": {"arn": function_arn}}, "interceptionPoints": list(points_of(request_only)),
             "inputConfiguration": {"passRequestHeaders": identity == "jwt-sub"}}
    if not request_only:
        entry["responseInterceptionMode"] = "BUFFERED"
    return entry


def merge(params, function_arn, identity, request_only=False):
    """(new parameters, None), or (None, (other function, points)) when another function holds a slot we need."""
    kept = []
    for entry in params.get(FIELD) or []:
        arn = function_of(entry)
        if arn and same_function(arn, function_arn):
            continue
        taken = sorted(set(entry.get("interceptionPoints") or []) & set(points_of(request_only)))
        if taken:
            return None, (arn or "another interceptor", taken)
        kept.append(entry)
    out = dict(params)
    out[FIELD] = kept + [ours(function_arn, identity, request_only)]
    return out, None


def detach(params, function_arn):
    out = dict(params)
    kept = [e for e in params.get(FIELD) or [] if not (function_of(e) and same_function(function_of(e), function_arn))]
    if kept:
        out[FIELD] = kept
    else:
        out.pop(FIELD, None)
    return out


def diff(before, after):
    a = json.dumps(before, indent=2, sort_keys=True, default=str).splitlines()
    b = json.dumps(after, indent=2, sort_keys=True, default=str).splitlines()
    return "\n".join(difflib.unified_diff(a, b, "gateway now", "gateway after this change", lineterm=""))


def wait_ready(client, gateway_id, sleep, limit):
    """(the gateway, a problem or None, the settings of its raw answer that the SDK does not know)."""
    waited = 0
    while True:
        gateway, unknown = read_gateway(client, gateway_id)
        status = gateway.get("status")
        if status == "READY":
            return gateway, None, unknown
        if status in FAILED:
            reasons = "; ".join(gateway.get("statusReasons") or [])
            return gateway, "the gateway is %s%s" % (status, (": " + reasons) if reasons else ""), unknown
        if waited >= limit:
            return gateway, "the gateway is still %s after %d s" % (status, limit), unknown
        sleep(5)
        waited += 5


def sdk_version():
    try:
        import botocore
        return "botocore " + botocore.__version__
    except ImportError:
        return "the installed SDK"


def verify(expected, gateway, client, function_arn, attached, request_only=False):
    """The fields that differ from what was written (our interceptor checked on its own: its points, BUFFERED on the
    RESPONSE point, and no payload filter that leaves the response body out)."""
    got = update_request(gateway, client)
    changed = [k for k in sorted(set(expected) | set(got)) if k != FIELD and expected.get(k) != got.get(k)]
    others_now = [e for e in got.get(FIELD) or [] if not same_function(function_of(e) or "", function_arn)]
    others_then = [e for e in expected.get(FIELD) or [] if not same_function(function_of(e) or "", function_arn)]
    mine = [e for e in got.get(FIELD) or [] if same_function(function_of(e) or "", function_arn)]
    if others_now != others_then:
        changed.append(FIELD + " (other interceptors)")
    points = sorted(points_of(request_only))
    if attached and not (len(mine) == 1 and sorted(mine[0].get("interceptionPoints") or []) == points):
        changed.append(FIELD + " (the Prisma AIRS interceptor is not on %s)" % " and ".join(points))
    if attached and len(mine) == 1:
        entry = mine[0]
        if "RESPONSE" in (entry.get("interceptionPoints") or []) and entry.get("responseInterceptionMode") != "BUFFERED":
            changed.append(FIELD + " (the RESPONSE point is not BUFFERED: a block could land after the client read "
                                   "the reply)")
        payload_filter = (entry.get("inputConfiguration") or {}).get("payloadFilter") or {}
        if any((x or {}).get("field") == "RESPONSE_BODY" for x in payload_filter.get("exclude") or []):
            changed.append(FIELD + " (a payload filter leaves RESPONSE_BODY out: replies would not be scanned)")
    if not attached and mine:
        changed.append(FIELD + " (the Prisma AIRS interceptor is still attached)")
    return changed


def main(argv=None, client=None, sleep=time.sleep, out=sys.stdout):
    parser = argparse.ArgumentParser(description="Attach the Prisma AIRS interceptor to an AgentCore Gateway.")
    parser.add_argument("--gateway", required=True, help="gateway id")
    parser.add_argument("--function-arn", required=True, help="ARN of the interceptor function (template output)")
    parser.add_argument("--identity", choices=("iam", "jwt-sub"), default="iam",
                        help="jwt-sub passes request headers (which carry tokens) to the interceptor")
    parser.add_argument("--request-only", action="store_true",
                        help="attach on the REQUEST point only (streams stay live): replies, MCP tool results and the "
                             "tool calls a model writes are then not scanned at the gateway")
    parser.add_argument("--detach", action="store_true", help="remove the Prisma AIRS interceptor, nothing else")
    parser.add_argument("--apply", action="store_true", help="write the change (default: show it only)")
    parser.add_argument("--force", action="store_true",
                        help="write even when the gateway holds settings this AWS SDK does not know (they are not "
                             "sent, and UpdateGateway may reset them)")
    parser.add_argument("--region")
    parser.add_argument("--profile")
    parser.add_argument("--wait-seconds", type=int, default=600)
    args = parser.parse_args(argv)

    def say(text=""):
        print(text, file=out)

    if client is None:
        import boto3
        client = boto3.session.Session(profile_name=args.profile, region_name=args.region).client(
            "bedrock-agentcore-control")
    gateway, unknown = read_gateway(client, args.gateway)
    if unknown is None:
        problem = ("GetGateway's raw answer could not be read, so settings that this AWS SDK (%s) does not know "
                   "could not be checked" % sdk_version())
    elif unknown:
        problem = "Gateway %s holds settings that this AWS SDK (%s) does not know: %s" % (
            args.gateway, sdk_version(), ", ".join(unknown))
    else:
        problem = None
    if problem and not args.force:
        say("Nothing changed. %s." % problem)
        say("UpdateGateway resets every setting it is not sent, and this SDK can send only the settings it knows, so a")
        say("write now could reset them, and a check made with the same SDK would not see it. Upgrade boto3 (pip")
        say("install --upgrade boto3) and run again, or run again with --force to write without them.")
        return 2
    if problem:
        say("--force: %s; they are not sent, and UpdateGateway may reset them." % problem)
    before = update_request(gateway, client)
    if args.detach:
        after, refusal = detach(before, args.function_arn), None
    else:
        after, refusal = merge(before, args.function_arn, args.identity, args.request_only)
    if args.request_only and not args.detach:
        say(REQUEST_ONLY)
    if refusal:
        other, points = refusal
        say("Nothing changed. The %s slot%s of gateway %s already hold%s another function:" % (
            " and ".join(points), "s" if len(points) > 1 else "", args.gateway, "" if len(points) > 1 else "s"))
        say("  " + other)
        say("A gateway holds one REQUEST and one RESPONSE interceptor, and that function may do authorization or")
        say("token exchange, so it is never replaced. Run the scan inside it instead: import prisma_airs_gateway in")
        say("that function and export handler = wrap(its_handler). wrap() scans the client's request before its code")
        say("runs and the target's answer before its code changes it. See the README section on wrap().")
        return 2
    if after == before:
        say("Nothing to change: gateway %s is already as requested." % args.gateway)
        return 0
    say("Gateway %s (%s), execution role %s" % (args.gateway, gateway.get("name"), gateway.get("roleArn")))
    say("The function's resource policy must let that role invoke it: deploy the template with GatewayRoleArn set to it.")
    say(diff(before, after))
    if not args.apply:
        say("Dry run: nothing was written. Run again with --apply to write this change.")
        return 0
    try:
        client.update_gateway(**after)
    except Exception as exc:
        say("UpdateGateway failed: %s" % exc)
        return 1
    gateway, failure, unknown_after = wait_ready(client, args.gateway, sleep, args.wait_seconds)
    if failure:
        say("The update did not complete: " + failure)
        return 1
    changed = verify(after, gateway, client, args.function_arn, not args.detach, args.request_only)
    if changed:
        say("Written, but these fields differ from what was sent: " + ", ".join(changed))
        return 1
    if not problem:
        say("Written and verified: the gateway is READY and every other setting is unchanged.")
        return 0
    say("Written and verified: the gateway is READY and every setting this AWS SDK knows is unchanged.")
    if unknown is None or unknown_after is None:
        say("Settings this SDK does not know could not be checked.")
    else:
        lost = [name for name in unknown if name not in unknown_after]
        say("Not sent (this SDK does not know them): %s. After the update the gateway %s." % (
            ", ".join(unknown), ("no longer holds " + ", ".join(lost)) if lost else "still holds them"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
