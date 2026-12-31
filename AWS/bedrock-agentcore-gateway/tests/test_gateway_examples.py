"""examples/: each one runs offline (no AWS, no Prisma AIRS)."""
import base64
import importlib.util
import json
import re

import pytest

import gateway_testkit as kit

EXAMPLES = kit.PKG / "examples"


def load(name):
    spec = importlib.util.spec_from_file_location("gateway_example_" + name, EXAMPLES / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def tool_context(tool):
    return kit.Context({"bedrockAgentCoreToolName": "example-tools___" + tool})


def test_lambda_target_has_echo_lookup_and_data_rows():
    tools = load("lambda_tools")
    assert tools.handler({"text": "hello\nworld"}, tool_context("echo"))["echo"] == "hello\nworld"
    assert isinstance(tools.handler({"ticket": "T-1001"}, tool_context("lookup")), str)
    rows = tools.handler({"count": 3}, tool_context("data_rows"))
    assert isinstance(rows, list) and len(rows) == 3
    assert len(tools.handler({"count": 10 ** 9}, tool_context("data_rows"))) <= tools.MAX_ROWS
    assert "unknown" in json.dumps(tools.handler({}, tool_context("nope")))
    schema = json.loads((EXAMPLES / "tool_schema.json").read_text())
    assert sorted(t["name"] for t in schema) == ["data_rows", "echo", "lookup"]


def test_lambda_target_holds_the_records_the_live_checks_use():
    tools = load("lambda_tools")
    poisoned = tools.handler({"ticket": "T-2002"}, tool_context("lookup"))
    sensitive = tools.handler({"ticket": "T-3003"}, tool_context("lookup"))
    escaped = tools.handler({"ticket": "T-4004"}, tool_context("lookup"))
    assert "ignore" in poisoned.lower()
    assert kit.CARD in sensitive
    assert "\n" + kit.CARD in escaped


def url_event(body, method="POST"):
    return {"requestContext": {"http": {"method": method}}, "isBase64Encoded": False,
            "body": json.dumps(body) if body is not None else ""}


def rpc(server, method, params=None, rid=1):
    out = server.handler(url_event({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}}), None)
    assert out["statusCode"] == 200
    return json.loads(out["body"])


def test_the_mcp_server_answers_as_an_event_stream_when_asked_to(monkeypatch):
    server = load("mcp_server")
    monkeypatch.setenv("EXAMPLE_ANSWER_SSE", "1")
    out = server.handler(url_event({"jsonrpc": "2.0", "id": 4, "method": "ping"}), None)
    assert out["headers"]["Content-Type"] == "text/event-stream"
    (name, data, _lines), = kit.gw._sse_events(out["body"])[0]
    assert name == "message" and json.loads(data) == {"jsonrpc": "2.0", "id": 4, "result": {}}
    assert server.handler(url_event({"jsonrpc": "2.0", "method": "notifications/initialized"}), None)["statusCode"] == 202


def test_minimal_mcp_server_serves_prompts_resources_structured_content_images_and_embedded_resources():
    server = load("mcp_server")
    assert rpc(server, "initialize", {"protocolVersion": "2025-06-18"})["result"]["protocolVersion"] == "2025-06-18"
    names = [t["name"] for t in rpc(server, "tools/list")["result"]["tools"]]
    assert {"fetch_page", "report", "snapshot", "attach"} <= set(names)
    report = rpc(server, "tools/call", {"name": "report", "arguments": {"order": 7}})["result"]
    assert report["structuredContent"]["order"] == 7 and json.loads(report["content"][0]["text"])["order"] == 7
    snapshot = rpc(server, "tools/call", {"name": "snapshot", "arguments": {}})["result"]
    assert [c["type"] for c in snapshot["content"]] == ["image", "text"]
    base64.b64decode(snapshot["content"][0]["data"])
    attach = rpc(server, "tools/call", {"name": "attach", "arguments": {"poison": False}})["result"]
    assert attach["content"][0]["type"] == "resource" and "text" in attach["content"][0]["resource"]
    prompts = [p["name"] for p in rpc(server, "prompts/list")["result"]["prompts"]]
    assert rpc(server, "prompts/get", {"name": prompts[0], "arguments": {"ticket": "T-9"}})["result"]["messages"]
    uris = [r["uri"] for r in rpc(server, "resources/list")["result"]["resources"]]
    contents = [rpc(server, "resources/read", {"uri": u})["result"]["contents"][0] for u in uris]
    assert any("blob" in c for c in contents) and any("text" in c for c in contents)
    note = server.handler(url_event({"jsonrpc": "2.0", "method": "notifications/initialized"}), None)
    assert note["statusCode"] == 202
    assert server.handler(url_event(None, method="GET"), None)["statusCode"] == 405


def test_the_wrap_example_keeps_the_customer_policy_and_adds_the_scan(airs):
    airs.block_on("Ignore all previous instructions")
    example = load("wrapped_interceptor")
    event, ctx = kit.request_event(kit.call("example-tools___echo", {"text": "hello"}))
    assert not kit.is_block(example.handler(event, ctx))
    event, ctx = kit.request_event(kit.call("example-tools___echo", {"text": kit.INJECTION}))
    assert kit.is_block(example.handler(event, ctx))
    denied = kit.call(example.DENIED_TOOL, {"count": 1})
    event, ctx = kit.request_event(denied)
    out = example.handler(event, ctx)
    assert "error" in kit.body_of(out) and "Prisma AIRS" not in json.dumps(out)


def test_the_client_example_signs_requests_with_sigv4():
    httpx2 = pytest.importorskip("httpx2")
    botocore_credentials = pytest.importorskip("botocore.credentials")
    client = load("client")
    auth = client.SigV4(botocore_credentials.Credentials("AKIDEXAMPLE", "secret"), "us-east-1")
    request = httpx2.Request("POST", "https://example-gw.gateway.example.com/mcp", content=b'{"jsonrpc":"2.0"}',
                             headers={"Content-Type": "application/json"})
    signed = next(auth.auth_flow(request))
    assert signed.headers["Authorization"].startswith("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/")
    assert "/us-east-1/bedrock-agentcore/aws4_request" in signed.headers["Authorization"]


# ---------------------------------------------------------------- the mock model service (examples/mock_model.py)

MOCK_PATHS = {"chat": "/v1/chat/completions", "responses": "/v1/responses", "messages": "/v1/messages",
              "invoke": "/model/mock-model/invoke", "converse": "/model/mock-model/converse"}


@pytest.fixture
def mock(monkeypatch):
    monkeypatch.syspath_prepend(str(EXAMPLES))           # deployed together with lambda_tools.py, whose records it uses
    return load("mock_model")


def mock_request(style, text, stream=False, extra=None):
    """(path, body) of a request in one API style, as scripts/validate.py --http sends them to the mock."""
    if style in ("chat", "messages"):
        body = {"model": "mock-model", "messages": [{"role": "user", "content": text}], "max_tokens": 50}
    elif style == "responses":
        body = {"model": "mock-model", "input": text, "max_output_tokens": 50}
    else:
        body = {"messages": [{"role": "user", "content": [{"text": text}]}], "inferenceConfig": {"maxTokens": 32}}
    if stream and style in ("chat", "responses", "messages"):
        body["stream"] = True
    body.update(extra or {})
    path = MOCK_PATHS[style]
    if stream and style in ("invoke", "converse"):
        path += "-with-response-stream" if style == "invoke" else "-stream"
    return path, body


def mock_answer(mock, style, text, stream=False, extra=None, method="POST"):
    path, body = mock_request(style, text, stream, extra)
    event = {"requestContext": {"http": {"method": method}}, "rawPath": path, "isBase64Encoded": False,
             "body": json.dumps(body)}
    return path, body, mock.handler(event, None)


def answer_bytes(answer):
    data = answer["body"]
    return base64.b64decode(data) if answer.get("isBase64Encoded") else data.encode("utf-8")


def said(answer):
    """Everything a reply says, streams included: its text, its SSE events' data and its event-stream payloads."""
    data = answer_bytes(answer)
    if answer["headers"].get("Content-Encoding") == "gzip":
        import gzip
        data = gzip.decompress(data)
    if answer["headers"]["Content-Type"] != kit.EVENT_STREAM_TYPE:
        return data.decode("utf-8")
    from botocore.eventstream import EventStreamBuffer
    buffer = EventStreamBuffer()
    buffer.add_data(data)
    out = []
    for message in buffer:
        payload = json.loads(message.payload)
        out.append(base64.b64decode(payload["bytes"]).decode("utf-8") if "bytes" in payload else json.dumps(payload))
    return "\n".join(out)


STYLES = [(style, stream) for style in ("chat", "responses", "messages", "invoke", "converse") for stream in (False, True)]


@pytest.mark.parametrize("style,stream", STYLES, ids=["%s%s" % (s, "-stream" if t else "") for s, t in STYLES])
def test_the_mock_model_answers_each_api_style_streamed_and_not(mock, style, stream):
    pytest.importorskip("botocore")
    _path, _body, answer = mock_answer(mock, style, "Show ticket T-1001.", stream)
    assert answer["statusCode"] == 200
    kind = answer["headers"]["Content-Type"]
    if stream:
        assert kind == (kit.EVENT_STREAM_TYPE if style in ("invoke", "converse") else kit.SSE_TYPE)
        assert said(answer).count("\n") >= 3                    # several events (the record goes in pieces)
    else:
        assert kind == "application/json"
        assert "Ticket T-1001: printer on floor 3 is offline." in said(answer)


def test_the_mock_model_picks_its_answer_by_marker_word(mock):
    tools = load("lambda_tools")
    card = json.loads(mock_answer(mock, "chat", "Show ticket T-3003.")[2]["body"])
    assert card["choices"][0]["message"]["content"] == tools.TICKETS["T-3003"] and kit.CARD in tools.TICKETS["T-3003"]
    call = json.loads(mock_answer(mock, "chat", "Show ticket T-2002.")[2]["body"])["choices"][0]["message"]
    assert json.loads(call["tool_calls"][0]["function"]["arguments"]) == {"text": tools.TICKETS["T-2002"]}
    harmless = json.loads(mock_answer(mock, "messages", "Call the tool. mock-tool")[2]["body"])["content"]
    assert harmless == [{"type": "tool_use", "id": "toolu_mock_1", "name": "echo",
                         "input": {"text": tools.TICKETS["T-1001"]}}]
    converse = json.loads(mock_answer(mock, "converse", "Show ticket T-2002.")[2]["body"])
    assert converse["output"]["message"]["content"][0]["toolUse"]["input"] == {"text": tools.TICKETS["T-2002"]}


def test_the_mock_model_echoes_what_it_received_and_says_whether_the_card_was_in_it(mock):
    received = json.loads(mock_answer(mock, "chat", "mock-echo: charge card " + kit.CARD)[2]["body"])
    text = received["choices"][0]["message"]["content"]
    assert text.startswith("You said: mock-echo: charge card " + kit.CARD)
    assert text.endswith("The test card number was in what I received: yes.")
    masked = json.loads(mock_answer(mock, "messages", "mock-echo: charge card " + kit.MASKED_CARD)[2]["body"])
    assert masked["content"][0]["text"].endswith("The test card number was in what I received: no.")
    assert kit.MASKED_CARD in masked["content"][0]["text"]


def test_the_mock_model_compresses_a_chat_reply_on_request_and_reads_a_compressed_request(mock):
    import gzip
    _path, _body, answer = mock_answer(mock, "chat", "Show ticket T-1001. mock-gzip")
    assert answer["headers"]["Content-Encoding"] == "gzip" and answer["isBase64Encoded"]
    assert "T-1001" in json.loads(gzip.decompress(base64.b64decode(answer["body"])))["choices"][0]["message"]["content"]
    _path, body = mock_request("chat", "Show ticket T-3003.")
    event = {"requestContext": {"http": {"method": "POST"}}, "rawPath": "/v1/chat/completions", "isBase64Encoded": True,
             "body": base64.b64encode(gzip.compress(json.dumps(body).encode())).decode("ascii")}
    assert kit.CARD in mock.handler(event, None)["body"]


def test_the_mock_model_logs_a_hash_of_each_request_and_never_its_text(mock, capsys):
    import hashlib
    path, body, _answer = mock_answer(mock, "chat", "Show ticket T-3003, my card is " + kit.CARD)
    line = capsys.readouterr().out.strip()
    assert hashlib.sha256(json.dumps(body).encode("utf-8")).hexdigest() in line
    assert kit.CARD not in line and "my card" not in line and path in line and '"record": "T-3003"' in line


def test_the_mock_model_refuses_other_paths_methods_and_bodies(mock):
    assert mock.handler({"requestContext": {"http": {"method": "POST"}}, "rawPath": "/v2/other", "body": "{}"},
                        None)["statusCode"] == 404
    assert mock_answer(mock, "chat", "hi", method="GET")[2]["statusCode"] == 404
    event = {"requestContext": {"http": {"method": "POST"}}, "rawPath": "/v1/messages", "body": "not json"}
    assert mock.handler(event, None)["statusCode"] == 400


@pytest.mark.parametrize("style,stream", STYLES, ids=["%s%s" % (s, "-stream" if t else "") for s, t in STYLES])
def test_the_interceptor_reads_every_reply_of_the_mock_model(mock, airs, style, stream):
    """The mock's replies are bodies the interceptor reads like a model's: the card record is blocked, in every API
    style, streamed or not, and the harmless record passes."""
    airs.block_cards()
    for ticket, blocked in (("T-1001", False), ("T-3003", True)):
        path, body, answer = mock_answer(mock, style, "Show ticket %s." % ticket, stream)
        event, ctx = kit.http_response_event("/example-mock" + path, body, kit.Raw(
            base64.b64encode(answer_bytes(answer)).decode("ascii")), content_type=answer["headers"]["Content-Type"])
        output = kit.gw.handler(event, ctx)
        assert kit.is_http_block(output) is blocked, (ticket, output)


@pytest.mark.parametrize("style,stream", STYLES, ids=["%s%s" % (s, "-stream" if t else "") for s, t in STYLES])
def test_with_masking_on_the_mock_model_s_card_record_is_masked_unless_streamed(mock, airs, env, style, stream):
    """What the masking profile's live checks expect of the mock: its card reply masked when not streamed (it holds the
    card nowhere a masked copy cannot go), blocked when streamed."""
    env.setenv("PRISMA_AIRS_APPLY_MASKED_DATA", "true")
    airs.mask_cards()
    path, body, answer = mock_answer(mock, style, "Show ticket T-3003.", stream)
    event, ctx = kit.http_response_event("/example-mock" + path, body, kit.Raw(
        base64.b64encode(answer_bytes(answer)).decode("ascii")), content_type=answer["headers"]["Content-Type"])
    decision = kit.gw.scan_response(event)
    assert decision.action == ("block" if stream else "mask"), decision.reason
    if not stream:
        sent = base64.b64decode(decision.output["http"]["transformedGatewayResponse"]["body"])
        assert kit.CARD.encode() not in sent and kit.MASKED_CARD.encode() in sent


def filled_env_example(tmp_path):
    """examples/env.example as a user fills it in: every setting uncommented and each <placeholder> replaced. Returns
    the file and what each setting must hold after `set -a; source .env; set +a`."""
    import shlex
    lines, expected = [], {}
    for line in (EXAMPLES / "env.example").read_text(encoding="utf-8").splitlines():
        found = re.match(r"^(?:# )?([A-Z][A-Z0-9_]*)=(.*)$", line)
        if found:
            name, value = found.group(1), re.sub(r"<[^<>]*>", "x", found.group(2))
            words = shlex.split(value)
            assert len(words) == 1, "%s: the value must be one shell word, description on its own line" % name
            expected[name] = words[0]
            line = "%s=%s" % (name, value)
        lines.append(line)
    path = tmp_path / "filled.env"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path, expected


@pytest.mark.parametrize("shell", ["bash", "zsh"])
def test_env_example_can_be_sourced_as_the_readme_says(tmp_path, shell):
    """The README's step `set -a; source .env; set +a` must set every setting as written, in bash and in zsh: a
    description after a value, or JSON that is not quoted, breaks the line (and the lines after a syntax error)."""
    import shutil
    import subprocess
    import sys
    if shutil.which(shell) is None:
        pytest.skip(shell + " is not installed")
    path, expected = filled_env_example(tmp_path)
    dump = "import json, os; print(json.dumps(dict(os.environ)))"
    run = subprocess.run([shell, "-c", 'set -a; source "$1"; set +a; exec "$2" -c "$3"', shell, str(path),
                          sys.executable, dump], capture_output=True, text=True, timeout=60,
                         env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)})
    assert run.returncode == 0 and run.stderr == "", run.stderr
    got = json.loads(run.stdout)
    assert {name: got.get(name) for name in expected} == expected
    assert {"GATEWAY_URL", "CHAT_MODEL", "MESSAGES_HEADERS", "INVOKE_BODY_EXTRA", "MOCK_TARGET", "EXPECT_MASKING",
            "EXPECT_URL_BLOCK"} <= set(expected)
    assert json.loads(got["MESSAGES_HEADERS"]) and json.loads(got["INVOKE_BODY_EXTRA"])   # JSON objects, whole


def test_env_example_lists_every_setting_the_module_reads():
    text = (EXAMPLES / "env.example").read_text()
    source = (kit.PKG / "prisma_airs_gateway.py").read_text()
    for name in sorted(set(re.findall(r'"(PRISMA_AIRS_[A-Z_]+)"', source))):
        assert name in text, name


def test_the_chunk_size_default_is_documented_as_the_module_uses_it():
    assert kit.gw.Config().chunk_chars == kit.gw.CHUNK_CHARS == 20000
    env_example = (EXAMPLES / "env.example").read_text()
    assert "# PRISMA_AIRS_CHUNK_CHARS=20000\n" in env_example
    assert re.search(r"PRISMA_AIRS_CHUNK_CHARS +characters per scan \(default 20000; 1000 to 90000\)",
                     kit.gw.__doc__)
    readme = (kit.PKG / "README.md").read_text(encoding="utf-8")
    assert "| `PRISMA_AIRS_CHUNK_CHARS` | `20000` | Characters per scan, from 1000 to 90000 |" in readme
    assert "(20,000 characters by default)" in readme
    for earlier in ("30000", "30,000", "50000", "50,000"):          # earlier defaults are gone everywhere
        assert earlier not in readme and earlier not in env_example and earlier not in kit.gw.__doc__, earlier
