"""
Example mock model service for scripts/validate.py --http: a Lambda function behind a function URL with IAM
authentication (AuthType AWS_IAM), added to the gateway as a passthrough INFERENCE target. Standard library only; no
model, no outbound calls. The passthrough target strips its own name, so the function sees the model paths:

  POST /v1/chat/completions                     Chat Completions (stream: true -> SSE, ends with data: [DONE])
  POST /v1/responses                            Responses (stream: true -> SSE with named response.* events)
  POST /v1/messages                             Messages (stream: true -> SSE message_start ... message_stop)
  POST /model/{id}/invoke                       InvokeModel: a Messages-style reply when the request has max_tokens,
                                                else a Converse-shaped reply (output.message.content)
  POST /model/{id}/invoke-with-response-stream  the same events as AWS event-stream chunk frames ({"bytes"})
  POST /model/{id}/converse                     Converse
  POST /model/{id}/converse-stream              ConverseStream (AWS event-stream frames named by event)

What it answers is chosen by a marker word anywhere in the request's text. The records are the lookup records of
lambda_tools.py, deployed in the same zip: no other test strings live here.

  T-3003     reply text = the T-3003 record (a public test card number)
  T-4004     reply text = the T-4004 record (the card right after a line break)
  T-2002     a tool call (tool "echo") whose arguments carry the T-2002 record (the example prompt injection)
  mock-tool  a tool call (tool "echo") whose arguments carry the harmless T-1001 record
  mock-echo  reply text = "You said: " and the newest user text as received, then whether the test card number was
             in it: the reply then shows what the target received, so a masked reply cannot pass for a masked request
  otherwise  reply text = the harmless T-1001 record
  mock-gzip  (Chat Completions, with any of the above) the reply body gzip-compressed, with Content-Encoding gzip

A gzip body (first bytes 1f 8b) is decompressed first. Each request writes one log line with the path, the API style,
the record chosen, the body length, whether it was gzip and the SHA-256 of the raw body as received, never the body
itself, so a check can tell whether a request that the interceptor blocked or rewrote ever reached the target as sent.

Deploy: zip this file with lambda_tools.py (handler mock_model.handler, Python 3.13), add a function URL with auth
type AWS_IAM, and add the URL to the gateway as a passthrough INFERENCE target whose outbound credential is the
gateway's IAM role for the service lambda (the role needs lambda:InvokeFunctionUrl and lambda:InvokeFunction on the
function). scripts/validate.py reads the target's name from MOCK_TARGET and the function's log group from
MOCK_LOG_GROUP.
"""
import base64
import gzip
import hashlib
import json
import re
import struct
import time
import zlib

from lambda_tools import TICKETS

TOOL = "echo"
CARD_DIGITS = re.sub(r"\D", "", re.search(r"\d{4}(?: \d{4}){3}", TICKETS["T-3003"]).group(0))   # the test card


# ---------------------------------------------------------------- reading the request

def _strings(value, out):
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for v in value.values():
            _strings(v, out)
    elif isinstance(value, list):
        for v in value:
            _strings(v, out)
    return out


def _user_text(body):
    """The newest user text in any of the request formats."""
    msgs = body.get("messages") if isinstance(body, dict) else None
    items = body.get("input") if isinstance(body, dict) else None
    if isinstance(items, str):
        return items
    turns = msgs if isinstance(msgs, list) else (items if isinstance(items, list) else [])
    for turn in reversed(turns):
        if isinstance(turn, dict) and turn.get("role") == "user":
            return " ".join(_strings(turn.get("content"), []))
    return ""


def _record(text):
    if "T-2002" in text:
        return "tool_call"
    for ticket in ("T-3003", "T-4004"):
        if ticket in text:
            return ticket
    if "mock-tool" in text:
        return "harmless_tool_call"
    if "mock-echo" in text:
        return "echo"
    return "harmless"


def _reply(record, body):
    """(text, tool call arguments): what the mock model says."""
    if record == "tool_call":
        return None, {"text": TICKETS["T-2002"]}
    if record == "harmless_tool_call":
        return None, {"text": TICKETS["T-1001"]}
    if record in ("T-3003", "T-4004"):
        return TICKETS[record], None
    if record == "echo":
        said = _user_text(body)
        held = "yes" if CARD_DIGITS in re.sub(r"\D", "", said) else "no"
        return "You said: %s\nThe test card number was in what I received: %s." % (said, held), None
    return TICKETS["T-1001"], None


def _pieces(text, n=3):
    """The text in n pieces, as a stream would send it."""
    size = max(1, -(-len(text) // n))
    return [text[i:i + size] for i in range(0, len(text), size)] or [""]


# ---------------------------------------------------------------- wire formats

def _json(status, obj, content_type="application/json"):
    return {"statusCode": status, "headers": {"Content-Type": content_type}, "body": json.dumps(obj)}


def _sse(events):
    out = []
    for name, data in events:
        line = data if isinstance(data, str) else json.dumps(data)
        out.append(("event: %s\n" % name if name else "") + "data: %s\n\n" % line)
    return {"statusCode": 200, "headers": {"Content-Type": "text/event-stream", "Cache-Control": "no-cache"},
            "body": "".join(out)}


def _frame(headers, payload):
    """One AWS event-stream message with valid checksums (string headers)."""
    raw = b""
    for name, value in headers.items():
        key, text = name.encode("utf-8"), value.encode("utf-8")
        raw += bytes([len(key)]) + key + b"\x07" + struct.pack(">H", len(text)) + text
    data = json.dumps(payload).encode("utf-8")
    prelude = struct.pack(">II", 12 + len(raw) + len(data) + 4, len(raw))
    prelude += struct.pack(">I", zlib.crc32(prelude) & 0xFFFFFFFF)
    message = prelude + raw + data
    return message + struct.pack(">I", zlib.crc32(message) & 0xFFFFFFFF)


def _event_stream(frames):
    return {"statusCode": 200, "headers": {"Content-Type": "application/vnd.amazon.eventstream"},
            "body": base64.b64encode(b"".join(frames)).decode("ascii"), "isBase64Encoded": True}


def _chunk(event):
    data = base64.b64encode(json.dumps(event).encode("utf-8")).decode("ascii")
    return _frame({":event-type": "chunk", ":content-type": "application/json", ":message-type": "event"},
                  {"bytes": data})


def _named(name, payload):
    return _frame({":event-type": name, ":content-type": "application/json", ":message-type": "event"}, payload)


# ---------------------------------------------------------------- the API styles

def chat(body, record, stream):
    text, args = _reply(record, body)
    model = body.get("model") or "mock-model"
    now = int(time.time())
    call = {"id": "call_mock_1", "type": "function", "function": {"name": TOOL, "arguments": json.dumps(args)}} \
        if args is not None else None
    if not stream:
        message = {"role": "assistant", "content": text}
        if call:
            message["tool_calls"] = [call]
        return _json(200, {"id": "chatcmpl-mock-1", "object": "chat.completion", "created": now, "model": model,
                           "choices": [{"index": 0, "message": message,
                                        "finish_reason": "tool_calls" if call else "stop"}],
                           "usage": {"prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20}})

    def chunk(delta, finish=None):
        return (None, {"id": "chatcmpl-mock-1", "object": "chat.completion.chunk", "created": now, "model": model,
                       "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]})
    events = [chunk({"role": "assistant", "content": ""})]
    if call:
        arguments = call["function"]["arguments"]
        events.append(chunk({"tool_calls": [{"index": 0, "id": "call_mock_1", "type": "function",
                                             "function": {"name": TOOL, "arguments": ""}}]}))
        events += [chunk({"tool_calls": [{"index": 0, "function": {"arguments": p}}]}) for p in _pieces(arguments)]
        events.append(chunk({}, "tool_calls"))
    else:
        events += [chunk({"content": p}) for p in _pieces(text)]
        events.append(chunk({}, "stop"))
    events.append((None, "[DONE]"))
    return _sse(events)


def responses(body, record, stream):
    text, args = _reply(record, body)
    model = body.get("model") or "mock-model"
    now = int(time.time())
    if args is not None:
        item = {"type": "function_call", "id": "fc_mock_1", "call_id": "call_mock_1", "name": TOOL,
                "arguments": json.dumps(args), "status": "completed"}
    else:
        item = {"type": "message", "id": "msg_mock_1", "status": "completed", "role": "assistant",
                "content": [{"type": "output_text", "text": text, "annotations": []}]}
    done = {"id": "resp_mock_1", "object": "response", "created_at": now, "status": "completed", "model": model,
            "output": [item], "usage": {"input_tokens": 10, "output_tokens": 10, "total_tokens": 20}}
    if not stream:
        return _json(200, done)
    seq = [0]

    def ev(kind, **fields):
        seq[0] += 1
        return (kind, dict({"type": kind, "sequence_number": seq[0]}, **fields))
    started = dict(done, status="in_progress", output=[])
    events = [ev("response.created", response=started), ev("response.in_progress", response=started)]
    if args is not None:
        events.append(ev("response.output_item.added", output_index=0, item=dict(item, arguments="",
                                                                                 status="in_progress")))
        events += [ev("response.function_call_arguments.delta", item_id="fc_mock_1", output_index=0, delta=p)
                   for p in _pieces(item["arguments"])]
        events.append(ev("response.function_call_arguments.done", item_id="fc_mock_1", output_index=0,
                         arguments=item["arguments"]))
    else:
        events.append(ev("response.output_item.added", output_index=0,
                         item=dict(item, content=[], status="in_progress")))
        events.append(ev("response.content_part.added", item_id="msg_mock_1", output_index=0, content_index=0,
                         part={"type": "output_text", "text": "", "annotations": []}))
        events += [ev("response.output_text.delta", item_id="msg_mock_1", output_index=0, content_index=0, delta=p)
                   for p in _pieces(text)]
        events.append(ev("response.output_text.done", item_id="msg_mock_1", output_index=0, content_index=0,
                         text=text))
        events.append(ev("response.content_part.done", item_id="msg_mock_1", output_index=0, content_index=0,
                         part=item["content"][0]))
    events.append(ev("response.output_item.done", output_index=0, item=item))
    events.append(ev("response.completed", response=done))
    return _sse(events)


def _messages_blocks(text, args):
    if args is not None:
        return [{"type": "tool_use", "id": "toolu_mock_1", "name": TOOL, "input": args}]
    return [{"type": "text", "text": text}]


def _messages_events(model, text, args):
    """The Messages stream events (also what InvokeModelWithResponseStream frames for a Messages-style body)."""
    events = [("message_start", {"type": "message_start", "message": {
        "id": "msg_mock_1", "type": "message", "role": "assistant", "model": model, "content": [],
        "stop_reason": None, "stop_sequence": None, "usage": {"input_tokens": 10, "output_tokens": 1}}})]
    if args is not None:
        events.append(("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {
            "type": "tool_use", "id": "toolu_mock_1", "name": TOOL, "input": {}}}))
        events += [("content_block_delta", {"type": "content_block_delta", "index": 0,
                                            "delta": {"type": "input_json_delta", "partial_json": p}})
                   for p in _pieces(json.dumps(args))]
    else:
        events.append(("content_block_start", {"type": "content_block_start", "index": 0,
                                               "content_block": {"type": "text", "text": ""}}))
        events += [("content_block_delta", {"type": "content_block_delta", "index": 0,
                                            "delta": {"type": "text_delta", "text": p}}) for p in _pieces(text)]
    events.append(("content_block_stop", {"type": "content_block_stop", "index": 0}))
    events.append(("message_delta", {"type": "message_delta", "delta": {
        "stop_reason": "tool_use" if args is not None else "end_turn", "stop_sequence": None},
        "usage": {"output_tokens": 10}}))
    events.append(("message_stop", {"type": "message_stop"}))
    return events


def messages(body, record, stream):
    text, args = _reply(record, body)
    model = body.get("model") or "mock-model"
    if not stream:
        return _json(200, {"id": "msg_mock_1", "type": "message", "role": "assistant", "model": model,
                           "content": _messages_blocks(text, args),
                           "stop_reason": "tool_use" if args is not None else "end_turn", "stop_sequence": None,
                           "usage": {"input_tokens": 10, "output_tokens": 10}})
    return _sse(_messages_events(model, text, args))


def _converse_content(text, args):
    if args is not None:
        return [{"toolUse": {"toolUseId": "tooluse_mock_1", "name": TOOL, "input": args}}]
    return [{"text": text}]


def _converse_events(text, args):
    """(name, payload) pairs of a ConverseStream (and of a Converse-shaped InvokeModel stream)."""
    events = [("messageStart", {"role": "assistant"})]
    if args is not None:
        events.append(("contentBlockStart", {"contentBlockIndex": 0, "start": {
            "toolUse": {"toolUseId": "tooluse_mock_1", "name": TOOL}}}))
        events += [("contentBlockDelta", {"contentBlockIndex": 0, "delta": {"toolUse": {"input": p}}})
                   for p in _pieces(json.dumps(args))]
    else:
        events += [("contentBlockDelta", {"contentBlockIndex": 0, "delta": {"text": p}}) for p in _pieces(text)]
    events.append(("contentBlockStop", {"contentBlockIndex": 0}))
    events.append(("messageStop", {"stopReason": "tool_use" if args is not None else "end_turn"}))
    events.append(("metadata", {"usage": {"inputTokens": 10, "outputTokens": 10, "totalTokens": 20},
                                "metrics": {"latencyMs": 5}}))
    return events


def invoke(body, record, stream, model):
    text, args = _reply(record, body)
    if "max_tokens" in body:                            # a Messages-style body
        if not stream:
            return _json(200, {"id": "msg_mock_1", "type": "message", "role": "assistant", "model": model,
                               "content": _messages_blocks(text, args),
                               "stop_reason": "tool_use" if args is not None else "end_turn",
                               "stop_sequence": None, "usage": {"input_tokens": 10, "output_tokens": 10}})
        return _event_stream([_chunk(data) for _name, data in _messages_events(model, text, args)])
    if not stream:
        return _json(200, {"output": {"message": {"role": "assistant", "content": _converse_content(text, args)}},
                           "stopReason": "tool_use" if args is not None else "end_turn",
                           "usage": {"inputTokens": 10, "outputTokens": 10, "totalTokens": 20}})
    return _event_stream([_chunk({name: data}) for name, data in _converse_events(text, args)])


def converse(body, record, stream):
    text, args = _reply(record, body)
    if not stream:
        return _json(200, {"output": {"message": {"role": "assistant", "content": _converse_content(text, args)}},
                           "stopReason": "tool_use" if args is not None else "end_turn",
                           "usage": {"inputTokens": 10, "outputTokens": 10, "totalTokens": 20},
                           "metrics": {"latencyMs": 5}})
    return _event_stream([_named(name, data) for name, data in _converse_events(text, args)])


def _gzipped(answer):
    """The same answer compressed, with Content-Encoding gzip (a target that compresses its replies)."""
    data = answer["body"].encode("utf-8") if not answer.get("isBase64Encoded") else base64.b64decode(answer["body"])
    headers = dict(answer["headers"], **{"Content-Encoding": "gzip"})
    return {"statusCode": answer["statusCode"], "headers": headers, "isBase64Encoded": True,
            "body": base64.b64encode(gzip.compress(data, mtime=0)).decode("ascii")}


# ---------------------------------------------------------------- the handler

def _route(path):
    parts = [p for p in path.split("/") if p]
    if parts == ["v1", "chat", "completions"]:
        return "chat", None
    if parts == ["v1", "responses"]:
        return "responses", None
    if parts == ["v1", "messages"]:
        return "messages", None
    if len(parts) >= 3 and parts[0] == "model":
        op, model = parts[-1], "/".join(parts[1:-1])
        if op in ("invoke", "invoke-with-response-stream", "converse", "converse-stream"):
            return op, model
    return None, None


def handler(event, context):
    http = (event.get("requestContext") or {}).get("http") or {}
    path = event.get("rawPath") or "/"
    raw = event.get("body") or ""
    data = base64.b64decode(raw) if event.get("isBase64Encoded") else raw.encode("utf-8")
    digest, received = hashlib.sha256(data).hexdigest(), len(data)
    zipped = data[:2] == b"\x1f\x8b"
    if zipped:
        try:
            data = gzip.decompress(data)
        except (OSError, EOFError):
            pass
    route, model = _route(path)
    try:
        body = json.loads(data.decode("utf-8")) if data else {}
    except ValueError:
        body = None
    record = _record(" ".join(_strings(body, []))) if isinstance(body, dict) else None
    print("mock-model " + json.dumps({"method": http.get("method"), "path": path, "style": route, "record": record,
                                      "received_len": received, "gzip": zipped, "received_sha256": digest}))
    if http.get("method") != "POST" or route is None:
        return _json(404, {"message": "no such mock route: %s" % path})
    if not isinstance(body, dict):
        return _json(400, {"message": "the mock reads JSON objects only"})
    if route == "chat":
        answer = chat(body, record, body.get("stream") is True)
        return _gzipped(answer) if "mock-gzip" in " ".join(_strings(body, [])) else answer
    if route == "responses":
        return responses(body, record, body.get("stream") is True)
    if route == "messages":
        return messages(body, record, body.get("stream") is True)
    if route in ("invoke", "invoke-with-response-stream"):
        return invoke(body, record, route.endswith("stream"), model)
    return converse(body, record, route.endswith("stream"))
