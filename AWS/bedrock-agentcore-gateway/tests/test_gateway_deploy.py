"""deploy/: the CloudFormation template, and attach.py against the SDK's real service model (Stubber, offline)."""
import copy
import datetime
import importlib.util
import io
import json

import pytest

import gateway_testkit as kit

yaml = pytest.importorskip("yaml")
boto3 = pytest.importorskip("boto3")
from botocore.awsrequest import AWSResponse  # noqa: E402
from botocore.stub import Stubber  # noqa: E402

DEPLOY = kit.PKG / "deploy"
FN = "arn:aws:lambda:us-east-1:111122223333:function:example-airs-interceptor"
OTHER_FN = "arn:aws:lambda:us-east-1:111122223333:function:example-token-exchange"
GW_ID = "example-gw-a1b2c3d4e5"


# ---------------------------------------------------------------- template.yaml

class CfnLoader(yaml.SafeLoader):
    pass


def _tag(loader, suffix, node):
    if isinstance(node, yaml.ScalarNode):
        value = loader.construct_scalar(node)
    elif isinstance(node, yaml.SequenceNode):
        value = loader.construct_sequence(node, deep=True)
    else:
        value = loader.construct_mapping(node, deep=True)
    return {"Ref" if suffix == "Ref" else "Fn::" + suffix: value}


CfnLoader.add_multi_constructor("!", _tag)


@pytest.fixture(scope="module")
def template():
    return yaml.load((DEPLOY / "template.yaml").read_text(encoding="utf-8"), Loader=CfnLoader)


def of_type(template, kind):
    found = {k: v for k, v in template["Resources"].items() if v["Type"] == kind}
    assert found, kind
    return found


def test_template_function_is_python_313_on_arm64_with_code_from_the_module(template):
    (name, fn), = of_type(template, "AWS::Lambda::Function").items()
    props = fn["Properties"]
    assert props["Runtime"] == "python3.13"
    assert props["Architectures"] == ["arm64"]
    assert props["Handler"] == "prisma_airs_gateway.handler"
    assert props["Code"] == "dist/prisma_airs_gateway.zip"   # Lambda takes a zip; "package" uploads a .py as is
    env = props["Environment"]["Variables"]
    assert env["PRISMA_AIRS_API_KEY_SECRET_ARN"] == {"Ref": "ApiKeySecretArn"}
    assert "PRISMA_AIRS_API_KEY" not in env
    for var in ("PRISMA_AIRS_PROFILE_NAME", "PRISMA_AIRS_PROFILE_ID", "PRISMA_AIRS_URL", "PRISMA_AIRS_ON_ERROR",
                "PRISMA_AIRS_ON_UNSCANNABLE", "PRISMA_AIRS_APPLY_MASKED_DATA", "PRISMA_AIRS_APP_NAME",
                "PRISMA_AIRS_TIMEOUT_S", "PRISMA_AIRS_CHUNK_CHARS", "PRISMA_AIRS_IDENTITY",
                "PRISMA_AIRS_PROVIDER_WEB_TOOLS", "PRISMA_AIRS_ON_BLOCKED_TOOL"):
        assert var in env, var
    assert env["PRISMA_AIRS_PROVIDER_WEB_TOOLS"] == {"Ref": "ProviderWebTools"}
    assert env["PRISMA_AIRS_ON_BLOCKED_TOOL"] == {"Ref": "OnBlockedTool"}


def test_template_memory_fits_multi_megabyte_bodies_and_the_timeout_stays_within_the_scan_budget(template):
    p = template["Parameters"]
    assert p["MemorySize"]["Default"] == 1024
    assert p["FunctionTimeoutSeconds"]["Default"] == 30


def test_template_parameters_and_their_safe_defaults(template):
    p = template["Parameters"]
    for name in ("ApiKeySecretArn", "ProfileName", "ProfileId", "AirsUrl", "OnError", "OnUnscannable",
                 "ApplyMaskedData", "AppName", "ScanTimeoutSeconds", "ChunkChars", "Identity", "GatewayRoleArn",
                 "LogRetentionDays", "ResourceTag"):
        assert name in p, name
    assert p["AirsUrl"]["Default"] == "https://service.api.aisecurity.paloaltonetworks.com"
    assert p["OnError"]["Default"] == "block" and p["OnUnscannable"]["Default"] == "block"
    assert p["ApplyMaskedData"]["Default"] == "false"
    assert p["Identity"]["AllowedValues"] == ["iam", "jwt-sub"]
    assert p["ProviderWebTools"]["Default"] == "allow" and p["ProviderWebTools"]["AllowedValues"] == ["allow", "block"]
    assert p["OnBlockedTool"]["Default"] == "remove" and p["OnBlockedTool"]["AllowedValues"] == ["remove", "block"]
    assert (p["ChunkChars"]["MinValue"], p["ChunkChars"]["MaxValue"], p["ChunkChars"]["Default"]) == (1000, 90000, 20000)
    assert "service.api.eu" not in (DEPLOY / "template.yaml").read_text()


def test_template_parameter_descriptions_say_what_the_code_does(template):
    d = {name: " ".join(p["Description"].split()) for name, p in template["Parameters"].items()}
    assert "no key or profile is set" in d["OnError"]
    for term in ("images, audio", "compressed body that cannot be decompressed", "event stream that cannot be decoded",
                 "not JSON (its text is then still scanned)", "STREAM response mode"):
        assert term in d["OnUnscannable"], term
    for term in ("MCP tool arguments and results", "inference and HTTP requests", "replies that are not streamed"):
        assert term in d["ApplyMaskedData"], term
    assert "carry no IAM principal" in d["Identity"] and "send no app_user" in d["Identity"]
    assert "--identity jwt-sub" in d["Identity"]
    assert "MCP servers" in d["ProviderWebTools"] and "passthrough" in d["ProviderWebTools"]
    assert "allowed on their own" in d["OnBlockedTool"] and "keeps the whole list back" in d["OnBlockedTool"]
    timeout = d["FunctionTimeoutSeconds"]
    assert "35 or less" in timeout and "at least 40 seconds at REQUEST and 35 at RESPONSE" in timeout
    assert "30 seconds for each batch in STREAM mode" in timeout


def test_template_role_reads_only_the_given_secret_and_writes_only_its_logs(template):
    (name, role), = of_type(template, "AWS::IAM::Role").items()
    statements = [s for pol in role["Properties"]["Policies"] for s in pol["PolicyDocument"]["Statement"]]
    actions = {a for s in statements for a in ([s["Action"]] if isinstance(s["Action"], str) else s["Action"])}
    assert "secretsmanager:GetSecretValue" in actions
    assert not any(a.endswith(":*") or a == "*" for a in actions)
    secret = [s for s in statements if "secretsmanager:GetSecretValue" in json.dumps(s["Action"])]
    assert len(secret) == 1 and secret[0]["Resource"] == {"Ref": "ApiKeySecretArn"}
    assert {"logs:CreateLogStream", "logs:PutLogEvents"} <= actions
    assert all(s.get("Resource") != "*" for s in statements)
    assert "ManagedPolicyArns" not in role["Properties"]


def test_template_log_group_has_retention_and_the_function_uses_it(template):
    (name, group), = of_type(template, "AWS::Logs::LogGroup").items()
    assert group["Properties"]["RetentionInDays"] == {"Ref": "LogRetentionDays"}
    (fname, fn), = of_type(template, "AWS::Lambda::Function").items()
    assert fn["Properties"]["LoggingConfig"]["LogGroup"] == {"Ref": name}


def test_template_grants_the_gateway_role_the_right_to_invoke_the_function(template):
    (name, perm), = of_type(template, "AWS::Lambda::Permission").items()
    props = perm["Properties"]
    assert props["Action"] == "lambda:InvokeFunction"
    assert props["Principal"] == {"Ref": "GatewayRoleArn"}


def test_the_invoke_permission_is_described_as_an_added_caller_not_as_the_only_one(template):
    # A resource-based permission adds an allow and denies no one: in the same account, a principal whose own IAM
    # policies allow lambda:InvokeFunction can still invoke the function.
    readme = " ".join((kit.PKG / "README.md").read_text(encoding="utf-8").replace("`", "").split())
    source = " ".join((DEPLOY / "template.yaml").read_text(encoding="utf-8").split())
    described = " ".join(template["Parameters"]["GatewayRoleArn"]["Description"].split())
    for text in (readme, source, described):
        assert "only principal" not in text and "lets only the gateway" not in text
    for text in (readme, described):
        assert "whose own IAM policies allow lambda:InvokeFunction can still invoke it" in text


def test_template_tags_every_resource_and_outputs_the_function_arn(template):
    for kind in ("AWS::Lambda::Function", "AWS::IAM::Role", "AWS::Logs::LogGroup"):
        (name, res), = of_type(template, kind).items()
        assert "Tags" in res["Properties"], kind
    (fname, fn), = of_type(template, "AWS::Lambda::Function").items()
    assert template["Outputs"]["FunctionArn"]["Value"] == {"Fn::GetAtt": [fname, "Arn"]}


# ---------------------------------------------------------------- attach.py

@pytest.fixture(scope="module")
def attach():
    spec = importlib.util.spec_from_file_location("gateway_attach", DEPLOY / "attach.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def client():
    return boto3.client("bedrock-agentcore-control", region_name="us-east-1", aws_access_key_id="testing",
                        aws_secret_access_key="testing")


def iso(value):
    if isinstance(value, datetime.datetime):
        return value.strftime("%Y-%m-%dT%H:%M:%SZ")
    raise TypeError(value)


class _Body:
    """The raw body of an HTTP answer, as botocore reads it."""

    def __init__(self, data):
        self.data = data

    def stream(self, **_):
        yield self.data

    def read(self, *_args, **_kwargs):
        data, self.data = self.data, b""
        return data


class Service:
    """The gateway API at the HTTP layer: botocore builds and signs each request and parses each answer from its raw
    JSON, as it does with the service itself, so attach.py meets a member its SDK model does not know exactly as it
    would live (the parser drops it). Answers are queued like Stubber's, and the requests are checked against the
    expected parameters."""

    def __init__(self, client):
        self.answers, self.sent = [], []
        client.meta.events.register("before-send", self.send)

    def add(self, operation, doc, expected=None):
        self.answers.append((operation, doc, expected))
        return self

    def send(self, request, **_):
        assert self.answers, "an unexpected call: %s %s" % (request.method, request.url)
        operation, doc, expected = self.answers.pop(0)
        assert request.method == {"get_gateway": "GET", "update_gateway": "PUT"}[operation], (operation, request.method)
        body = json.loads(request.body) if request.body else {}
        self.sent.append((operation, body))
        if expected is not None:
            assert request.url.rstrip("/").endswith("/gateways/" + expected["gatewayIdentifier"]), request.url
            assert body == {k: v for k, v in expected.items() if k != "gatewayIdentifier"}, body
        data = json.dumps(doc, default=iso).encode("utf-8")
        return AWSResponse(request.url, 200, {"content-type": "application/json"}, _Body(data))

    def assert_done(self):
        assert not self.answers, "answers never asked for: %s" % [a[0] for a in self.answers]


WHEN = datetime.datetime(2026, 12, 1, tzinfo=datetime.timezone.utc)


def gateway(interceptors=None, **changes):
    doc = {
        "gatewayArn": "arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/" + GW_ID,
        "gatewayId": GW_ID, "gatewayUrl": "https://" + GW_ID + ".gateway.example.com/mcp",
        "createdAt": WHEN, "updatedAt": WHEN, "status": "READY", "name": "example-gw", "description": "example",
        "roleArn": "arn:aws:iam::111122223333:role/example-gateway-role", "protocolType": "MCP",
        "protocolConfiguration": {"mcp": {"supportedVersions": ["2025-06-18", "2026-07-28"], "searchType": "SEMANTIC",
                                          "instructions": "Use the tools.",
                                          "sessionConfiguration": {"sessionTimeoutInSeconds": 3600}}},
        "authorizerType": "AWS_IAM",
        "kmsKeyArn": "arn:aws:kms:us-east-1:111122223333:key/00000000-0000-0000-0000-000000000000",
        "policyEngineConfiguration": {"arn": "arn:aws:bedrock-agentcore:us-east-1:111122223333:policy-engine/example",
                                      "mode": "ENFORCE"},
        "exceptionLevel": "DEBUG", "wafConfiguration": {"failureMode": "FAIL_CLOSE"},
        "webAclArn": "arn:aws:wafv2:us-east-1:111122223333:regional/webacl/example/1",
        "workloadIdentityDetails": {"workloadIdentityArn": "arn:aws:bedrock-agentcore:us-east-1:111122223333:x/y"},
        "workloadIdentityTemplateArn": "arn:aws:bedrock-agentcore:us-east-1:111122223333:template/example",
    }
    if interceptors is not None:
        doc["interceptorConfigurations"] = interceptors
    doc.update(changes)
    return doc


def ours(headers=False, request_only=False):
    if request_only:
        return {"interceptor": {"lambda": {"arn": FN}}, "interceptionPoints": ["REQUEST"],
                "inputConfiguration": {"passRequestHeaders": headers}}
    return {"interceptor": {"lambda": {"arn": FN}}, "interceptionPoints": ["REQUEST", "RESPONSE"],
            "inputConfiguration": {"passRequestHeaders": headers}, "responseInterceptionMode": "BUFFERED"}


READ_ONLY = ("gatewayArn", "gatewayId", "gatewayUrl", "createdAt", "updatedAt", "status", "webAclArn",
             "workloadIdentityDetails", "statusReasons")


def update_params(doc, interceptors):
    params = {k: copy.deepcopy(v) for k, v in doc.items() if k not in READ_ONLY and k != "interceptorConfigurations"}
    params["gatewayIdentifier"] = GW_ID
    if interceptors:
        params["interceptorConfigurations"] = interceptors
    return params


def run(attach, c, *args):
    out = io.StringIO()
    code = attach.main(["--gateway", GW_ID, "--function-arn", FN, *args], client=c, sleep=lambda s: None, out=out)
    return code, out.getvalue()


def test_attach_dry_run_shows_a_diff_and_writes_nothing(attach):
    c = client()
    svc = Service(c)
    svc.add("get_gateway", gateway(), {"gatewayIdentifier": GW_ID})
    code, text = run(attach, c)
    svc.assert_done()
    assert code == 0
    assert FN in text and "+" in text and "--apply" in text


def test_attach_apply_keeps_every_other_field_waits_for_ready_and_verifies(attach):
    c = client()
    before = gateway()
    after = gateway([ours()])
    svc = Service(c)
    svc.add("get_gateway", before, {"gatewayIdentifier": GW_ID})
    svc.add("update_gateway", dict(after, status="UPDATING"), update_params(before, [ours()]))
    svc.add("get_gateway", dict(after, status="UPDATING"), {"gatewayIdentifier": GW_ID})
    svc.add("get_gateway", after, {"gatewayIdentifier": GW_ID})
    code, text = run(attach, c, "--apply")
    svc.assert_done()
    assert code == 0, text
    assert "verified" in text.lower()


def test_attach_copies_fields_named_only_by_the_service_model(attach):
    source = (DEPLOY / "attach.py").read_text(encoding="utf-8")
    for field in ("wafConfiguration", "workloadIdentityTemplateArn", "policyEngineConfiguration", "kmsKeyArn",
                  "exceptionLevel", "protocolConfiguration"):
        assert field not in source                                    # taken from the model, never hard-coded
    params = attach.update_request(gateway(), client())
    assert params == update_params(gateway(), None)


def test_attach_turns_on_header_pass_through_only_for_jwt_identity(attach):
    c = client()
    before = gateway()
    after = gateway([ours(headers=True)])
    svc = Service(c)
    svc.add("get_gateway", before, {"gatewayIdentifier": GW_ID})
    svc.add("update_gateway", after, update_params(before, [ours(headers=True)]))
    svc.add("get_gateway", after, {"gatewayIdentifier": GW_ID})
    code, text = run(attach, c, "--identity", "jwt-sub", "--apply")
    svc.assert_done()
    assert code == 0, text


@pytest.mark.parametrize("points", [["REQUEST"], ["RESPONSE"], ["REQUEST", "RESPONSE"]])
def test_attach_never_replaces_another_function_and_explains_wrap(attach, points):
    c = client()
    other = {"interceptor": {"lambda": {"arn": OTHER_FN}}, "interceptionPoints": points,
             "inputConfiguration": {"passRequestHeaders": True}}
    svc = Service(c)
    svc.add("get_gateway", gateway([other]), {"gatewayIdentifier": GW_ID})
    code, text = run(attach, c, "--apply")
    svc.assert_done()
    assert code == 2
    assert OTHER_FN in text and "wrap(" in text


def test_attach_is_idempotent(attach):
    c = client()
    svc = Service(c)
    svc.add("get_gateway", gateway([ours()]), {"gatewayIdentifier": GW_ID})
    code, text = run(attach, c, "--apply")
    svc.assert_done()
    assert code == 0 and "nothing to change" in text.lower()


def test_detach_removes_only_ours(attach):
    c = client()
    before = gateway([ours()])
    after = gateway()
    svc = Service(c)
    svc.add("get_gateway", before, {"gatewayIdentifier": GW_ID})
    svc.add("update_gateway", after, update_params(before, None))
    svc.add("get_gateway", after, {"gatewayIdentifier": GW_ID})
    code, text = run(attach, c, "--detach", "--apply")
    svc.assert_done()
    assert code == 0, text


def test_a_changed_field_after_apply_is_reported(attach):
    c = client()
    before = gateway()
    changed = gateway([ours()], description="something else")
    svc = Service(c)
    svc.add("get_gateway", before, {"gatewayIdentifier": GW_ID})
    svc.add("update_gateway", changed, update_params(before, [ours()]))
    svc.add("get_gateway", changed, {"gatewayIdentifier": GW_ID})
    code, text = run(attach, c, "--apply")
    assert code == 1
    assert "description" in text


def test_a_failed_update_is_reported(attach):
    c = client()
    before = gateway()
    svc = Service(c)
    svc.add("get_gateway", before, {"gatewayIdentifier": GW_ID})
    svc.add("update_gateway", dict(before, status="UPDATING"), update_params(before, [ours()]))
    svc.add("get_gateway", dict(before, status="UPDATE_UNSUCCESSFUL",
                                          statusReasons=["role cannot invoke the function"]),
                      {"gatewayIdentifier": GW_ID})
    code, text = run(attach, c, "--apply")
    assert code == 1 and "UPDATE_UNSUCCESSFUL" in text


def test_make_zip_builds_the_function_zip_with_the_module_at_its_root(tmp_path):
    """The template's code is a zip that deploy/make_zip.py builds: Lambda cannot unzip a bare .py file."""
    import subprocess, sys, zipfile
    out = tmp_path / "function.zip"
    subprocess.run([sys.executable, str(DEPLOY / "make_zip.py"), "--out", str(out)], check=True)
    with zipfile.ZipFile(out) as z:
        assert z.namelist() == ["prisma_airs_gateway.py"]
        assert z.read("prisma_airs_gateway.py") == (DEPLOY.parent / "prisma_airs_gateway.py").read_bytes()


# ---------------------------------------------------------------- request-only, and what verify() checks

def test_request_only_attaches_on_the_request_point_and_says_replies_are_not_scanned(attach):
    c = client()
    before = gateway()
    after = gateway([ours(request_only=True)])
    svc = Service(c)
    svc.add("get_gateway", before, {"gatewayIdentifier": GW_ID})
    svc.add("update_gateway", after, update_params(before, [ours(request_only=True)]))
    svc.add("get_gateway", after, {"gatewayIdentifier": GW_ID})
    code, text = run(attach, c, "--request-only", "--apply")
    svc.assert_done()
    assert code == 0, text
    assert "replies are not scanned" in text.lower()
    assert "verified" in text.lower()


def test_request_only_dry_run_also_says_so(attach):
    c = client()
    svc = Service(c)
    svc.add("get_gateway", gateway(), {"gatewayIdentifier": GW_ID})
    code, text = run(attach, c, "--request-only")
    assert code == 0 and "replies are not scanned" in text.lower() and '"RESPONSE"' not in text.split("+++")[-1]


def test_switching_to_request_only_replaces_the_interceptor_entry(attach):
    c = client()
    before = gateway([ours()])
    after = gateway([ours(request_only=True)])
    svc = Service(c)
    svc.add("get_gateway", before, {"gatewayIdentifier": GW_ID})
    svc.add("update_gateway", after, update_params(before, [ours(request_only=True)]))
    svc.add("get_gateway", after, {"gatewayIdentifier": GW_ID})
    code, text = run(attach, c, "--request-only", "--apply")
    svc.assert_done()
    assert code == 0, text


def test_verify_reports_a_response_point_that_is_not_buffered(attach):
    c = client()
    before = gateway()
    streaming = dict(ours(), responseInterceptionMode="STREAM",
                     responseStreamingConfiguration={"maxEventsPerInvocation": 10})
    svc = Service(c)
    svc.add("get_gateway", before, {"gatewayIdentifier": GW_ID})
    svc.add("update_gateway", gateway([ours()]), update_params(before, [ours()]))
    svc.add("get_gateway", gateway([streaming]), {"gatewayIdentifier": GW_ID})
    code, text = run(attach, c, "--apply")
    assert code == 1 and "BUFFERED" in text


def test_verify_reports_a_payload_filter_that_leaves_the_response_body_out(attach):
    c = client()
    before = gateway()
    filtered = dict(ours(), inputConfiguration={"passRequestHeaders": False,
                                                "payloadFilter": {"exclude": [{"field": "RESPONSE_BODY"}]}})
    svc = Service(c)
    svc.add("get_gateway", before, {"gatewayIdentifier": GW_ID})
    svc.add("update_gateway", gateway([ours()]), update_params(before, [ours()]))
    svc.add("get_gateway", gateway([filtered]), {"gatewayIdentifier": GW_ID})
    code, text = run(attach, c, "--apply")
    assert code == 1 and "RESPONSE_BODY" in text


def test_attaching_again_replaces_an_entry_of_ours_in_stream_mode_with_buffered(attach):
    c = client()
    streaming = dict(ours(), responseInterceptionMode="STREAM",
                     responseStreamingConfiguration={"maxEventsPerInvocation": 10})
    before = gateway([streaming])
    after = gateway([ours()])
    svc = Service(c)
    svc.add("get_gateway", before, {"gatewayIdentifier": GW_ID})
    svc.add("update_gateway", after, update_params(before, [ours()]))
    svc.add("get_gateway", after, {"gatewayIdentifier": GW_ID})
    code, text = run(attach, c, "--apply")
    svc.assert_done()
    assert code == 0, text


# ---------------------------------------------------------------- settings the local AWS SDK does not know

UNKNOWN = [({"futureSetting": {"mode": "ON"}}, "futureSetting"),
           ({"protocolConfiguration": {"mcp": {"supportedVersions": ["2025-06-18"], "futureOption": True}}},
            "protocolConfiguration.mcp.futureOption"),
           ({"interceptorConfigurations": [dict(ours(), futureOption=1)]}, "interceptorConfigurations[0].futureOption")]


@pytest.mark.parametrize("extra,path", UNKNOWN, ids=[u[1] for u in UNKNOWN])
def test_attach_refuses_to_write_when_the_gateway_holds_a_setting_the_sdk_does_not_know(attach, extra, path):
    """botocore's parser drops a member its model does not know, so UpdateGateway would go without it and the service
    would reset it, while a check made with the same model would call everything unchanged. attach.py reads the raw
    answer and refuses, naming the member, dry run or not."""
    for args in (["--apply"], []):
        c = client()
        svc = Service(c).add("get_gateway", gateway(**extra), {"gatewayIdentifier": GW_ID})
        code, text = run(attach, c, *args)
        svc.assert_done()                                          # no UpdateGateway was sent
        assert code == 2, text
        assert path in text and "upgrade boto3" in text.lower() and "--force" in text, text
        assert "Written" not in text


def test_force_writes_without_the_unknown_setting_and_says_what_became_of_it(attach):
    c = client()
    before = gateway(futureSetting={"mode": "ON"})
    after = gateway([ours()])                                      # the service reset what it was not sent
    svc = Service(c)
    svc.add("get_gateway", before, {"gatewayIdentifier": GW_ID})
    svc.add("update_gateway", dict(after, status="UPDATING"), update_params(gateway(), [ours()]))
    svc.add("get_gateway", after, {"gatewayIdentifier": GW_ID})
    code, text = run(attach, c, "--apply", "--force")
    svc.assert_done()
    assert code == 0, text
    assert "futureSetting" in text and "no longer holds" in text
    assert "every other setting is unchanged" not in text


def test_without_a_readable_raw_answer_the_settings_cannot_be_checked_and_attach_refuses(attach):
    """A stubbed client gives the parsed answer only: what the SDK dropped cannot be seen, so nothing is written."""
    c = client()
    with Stubber(c) as stub:
        stub.add_response("get_gateway", gateway(), {"gatewayIdentifier": GW_ID})
        code, text = run(attach, c, "--apply")
    assert code == 2 and "could not be read" in text and "--force" in text, text


def test_request_only_says_plainly_what_the_gateway_then_leaves_unscanned(attach):
    """The REQUEST point alone scans what a model or a target receives; MCP tool results and the tool calls a model
    writes come back on the RESPONSE point, so they are then not scanned at the gateway."""
    for text in (attach.REQUEST_ONLY, attach.__doc__):
        flat = " ".join(text.split()).lower()
        assert "mcp tool results" in flat and "tool calls a model writes" in flat, text
        assert "not scanned at the gateway" in flat, text
    c = client()
    svc = Service(c).add("get_gateway", gateway(), {"gatewayIdentifier": GW_ID})
    code, text = run(attach, c, "--request-only")
    svc.assert_done()
    assert code == 0 and attach.REQUEST_ONLY.split(":")[0] in text
