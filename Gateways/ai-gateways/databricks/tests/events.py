"""Request and reply bodies per api_type, built from the documented shapes (brief A1, A13)."""
import json

CHAT = ("mlflow/v1/chat/completions", "openai/v1/chat/completions", "cursor/v1/chat/completions")
RESPONSES = ("mlflow/v1/responses", "openai/v1/responses")
EMBEDDINGS = ("mlflow/v1/embeddings", "openai/v1/embeddings")
GEMINI = ("gemini/v1/generateContent", "gemini/v1/streamGenerateContent")


def call_body(api_type, text):
    if api_type in CHAT:
        return {"model": "m", "max_tokens": 64,
                "messages": [{"role": "system", "content": "You are helpful."}, {"role": "user", "content": text}]}
    if api_type in RESPONSES:
        return {"model": "m", "instructions": "Be brief.",
                "input": [{"role": "user", "content": [{"type": "input_text", "text": text}]}]}
    if api_type in EMBEDDINGS:
        return {"model": "m", "input": [text]}
    if api_type == "anthropic/v1/messages":
        return {"model": "m", "system": "Be brief.", "max_tokens": 64,
                "messages": [{"role": "user", "content": [{"type": "text", "text": text}]}]}
    if api_type in GEMINI:
        return {"systemInstruction": {"parts": [{"text": "Be brief."}]},
                "contents": [{"role": "user", "parts": [{"text": text}]}]}
    raise KeyError(api_type)


def reply_body(api_type, text):
    if api_type in CHAT:
        return {"id": "c1", "object": "chat.completion", "model": "m",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}]}
    if api_type in RESPONSES:
        return {"id": "r1", "object": "response",
                "output": [{"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": text}]}]}
    if api_type == "anthropic/v1/messages":
        return {"id": "m1", "type": "message", "role": "assistant", "content": [{"type": "text", "text": text}],
                "stop_reason": "end_turn"}
    if api_type in GEMINI:
        return {"candidates": [{"content": {"role": "model", "parts": [{"text": text}]}, "finishReason": "STOP"}]}
    raise KeyError(api_type)


def placed(where, card):
    """An openai chat request with the card only in one place."""
    msgs = [{"role": "system", "content": "You are helpful."}, {"role": "user", "content": "Hello"}]
    body = {"model": "m", "messages": msgs}
    if where == "system":
        msgs[0]["content"] = card
    elif where == "developer":
        msgs.insert(1, {"role": "developer", "content": card})
    elif where == "assistant":
        msgs.insert(1, {"role": "assistant", "content": card})
    elif where == "assistant_prefill":
        msgs.append({"role": "assistant", "content": card})
    elif where == "tool_calls_arguments":
        msgs.append({"role": "assistant", "content": None, "tool_calls": [
            {"id": "t1", "type": "function", "function": {"name": "f", "arguments": json.dumps({"note": card})}}]})
    elif where == "tool_result_message":
        msgs.append({"role": "tool", "tool_call_id": "t1", "content": card})
    elif where == "instructions":
        body["instructions"] = card
    elif where == "tool_description":
        body["tools"] = [{"type": "function", "function": {"name": "f", "description": card, "parameters": {}}}]
    elif where == "unknown_field":
        body["zzz_extra"] = {"deep": [card]}
    elif where == "anthropic_text_document":
        body["messages"][1]["content"] = [{"type": "document", "source": {"type": "text", "media_type": "text/plain",
                                                                          "data": card}}]
    else:
        raise KeyError(where)
    return body


PARTS = {
    "image_url": {"type": "image_url", "image_url": {"url": "https://example.invalid/i.png"}},
    "input_audio": {"type": "input_audio", "input_audio": {"data": "AAAA", "format": "wav"}},
    "file": {"type": "file", "file": {"file_id": "f-1"}},
    "image": {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "AAAA"}},
    "document": {"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": "AAAA"}},
}


def with_part(name):
    return {"model": "m", "messages": [{"role": "user", "content": [{"type": "text", "text": "Hello"}, PARTS[name]]}]}


# ---------------------------------------------------------------- streamed replies, as the list of their chunks

def streamed(*deltas):
    return [{"choices": [{"index": 0, "delta": d}]} for d in ({"role": "assistant", "content": ""}, *deltas)]


def thought(text, **more):
    """A piece of reasoning as Databricks' reasoning models send it: content is a list of parts, not a text."""
    return {"content": [{"type": "reasoning", "summary": [{"type": "summary_text", "text": text, **more}]}]}


def said(text):
    return {"content": [{"type": "text", "text": text}]}


def called(index=0, **function):
    return {"tool_calls": [{"index": index, "type": "function", "function": function}]}


def chat_streams(card):
    """Streamed chat replies that hold the card: in pieces where pieces are joined, else whole, in a place of another
    type than usual."""
    pieces = [card[i:i + 3] for i in range(0, len(card), 3)]
    choice, split = streamed()[0]["choices"][0], streamed(*({"content": p} for p in pieces))
    return {
        "an error in between": [*split[:4], {"error": {"message": "x"}}, *split[4:]],
        "other values in between": [*split[:4], "x", None, [7], *split[4:]],
        "a chunk with no choices": [*streamed({"content": "x"}), {"error": {"message": card}}],
        "choices an object": [*streamed({"content": "x"}), {"choices": {"text": card}}],
        "a chunk that is a text": [*streamed({"content": "x"}), card],
        "a chunk that is a list": [[card], *streamed({"content": "x"})],
        "reasoning parts": streamed(*map(thought, pieces)),
        "text parts": streamed(*map(said, pieces)),
        "text parts and strings": streamed(*(said(p) if i % 2 else {"content": p} for i, p in enumerate(pieces))),
        "a list of strings": streamed(*({"content": [p]} for p in pieces)),
        "content an object": streamed(*({"content": said(p)["content"][0]} for p in pieces)),
        "thinking parts": streamed(*({"content": [{"type": "thinking", "thinking": p}]} for p in pieces)),
        "thinking parts with a list": streamed(*({"content": [{"type": "thinking", "thinking": said(p)["content"]}]}
                                                 for p in pieces)),
        "another kind of part": streamed({"content": [{"type": "x", "y": card}]}),
        "a part whose kind is a list": streamed({"content": [{"type": ["text"], "text": card}]}),
        "a second summary": streamed({"content": [{"type": "reasoning", "summary": [
            {"type": "summary_text", "text": "x"}, {"type": "summary_text", "text": card}]}]}),
        "a summary that is a text": streamed({"content": [{"type": "reasoning", "summary": card}]}),
        "a signature": streamed(thought("", signature=card)),
        "reasoning in pieces": streamed(*({"reasoning": p} for p in pieces)),
        "reasoning_content in pieces": streamed(*({"reasoning_content": p} for p in pieces)),
        "both reasoning members": streamed(*({"reasoning_content": p, "reasoning": p} for p in pieces)),
        "reasoning_details": streamed(*({"reasoning_details": [{"type": "reasoning.text", "text": p, "index": 0}]}
                                        for p in pieces)),
        "a summary in reasoning_details": streamed(*({"reasoning_details": [
            {"type": "reasoning.summary", "summary": p, "index": 1}]} for p in pieces)),
        "thinking_blocks": streamed(*({"thinking_blocks": [{"type": "thinking", "thinking": p}]} for p in pieces)),
        "a refusal": streamed(*({"refusal": p} for p in pieces)),
        "an audio transcript": streamed(*({"audio": {"id": "a1", "transcript": p}} for p in pieces)),
        "a function_call": streamed({"function_call": {"name": "f", "arguments": ""}},
                                    *({"function_call": {"arguments": p}} for p in pieces)),
        "a custom tool's input": streamed(*({"tool_calls": [{"index": 0, "type": "custom", "custom": {"input": p}}]}
                                            for p in pieces)),
        "reasoning a list": streamed({"reasoning": [{"text": card}]}),
        "reasoning an object": streamed({"reasoning": {"text": card}}),
        "reasoning_content a list": streamed({"reasoning_content": [card]}),
        "reasoning_content an object": streamed({"reasoning_content": {"text": card}}),
        "arguments in pieces": streamed(called(name="f", arguments=""), *(called(arguments=p) for p in pieces)),
        "arguments an object": streamed(called(name="f", arguments={"type": card})),
        "arguments a list": streamed(called(name="f", arguments=[card])),
        "a name that is an object": streamed(called(name={"text": card})),
        "a name that is a number": streamed(called(name=int(card.replace(" ", "")))),
        "another member of a function": streamed(called(name="f", note=card)),
        "a function that is a text": streamed({"tool_calls": [{"index": 0, "function": card}]}),
        "a tool call that is a text": streamed({"tool_calls": [card]}),
        "a tool call that is a list": streamed({"tool_calls": [[card]]}),
        "tool_calls an object": streamed(*({"tool_calls": called(arguments=p)["tool_calls"][0]} for p in pieces)),
        "tool_calls a text": streamed({"tool_calls": card}),
        "tool_calls a number": streamed({"tool_calls": int(card.replace(" ", ""))}),
        "a delta that is a text": streamed(card),
        "a delta that is a list": streamed([{"text": card}]),
        "a choice that is a text": [{"choices": [choice, card]}],
        "a choice that is a list": [{"choices": [choice, [card]]}],
        "an index that is a text": [{"choices": [choice, {"index": card, "delta": {}}]}],
        "an index that is a list": [{"choices": [choice, {"index": [card], "delta": {"content": "x"}}]}],
        "an index of a tool call": streamed({"tool_calls": [{"index": [card], "function": {"name": "f"}}]}),
        "a finish_reason that is an object": [{"choices": [{**choice, "finish_reason": {"a": card}}]}],
    }


def other_streams(card):
    """The same for streamed Responses events and Gemini replies."""
    pieces = [card[i:i + 3] for i in range(0, len(card), 3)]
    event = {"type": "response.output_text.delta", "item_id": "m1", "output_index": 0, "content_index": 0, "delta": "x"}

    def claude(kind, name):
        block = {"type": "tool_use", "id": "t1", "name": "f", "input": {}} if name == "partial_json" else {
            "type": name, name: ""}
        at = {"type": "content_block_delta", "index": 0}
        deltas = [{**at, "delta": {"type": kind, name: p}} for p in pieces]
        return [{"type": "message_start", "message": {"id": "m1", "role": "assistant", "content": []}},
                {"type": "content_block_start", "index": 0, "content_block": block}, *deltas[:3], {"type": "ping"},
                *deltas[3:], {"type": "content_block_stop", "index": 0}, {"type": "message_stop"}]

    def part(kind):
        return [{**event, "type": f"response.{kind}.delta", "delta": p} for p in pieces]

    def gemini(*contents):
        first = {"role": "model", "parts": [{"text": "x "}]}
        return [{"candidates": [{"index": 0, "content": c}]} for c in (first, *contents)]
    events, replies = [{**event, "delta": p} for p in pieces], gemini(*({"parts": [{"text": p}]} for p in pieces))
    return {
        "Responses: text in pieces": events,
        "Responses: a refusal": part("refusal"),
        "Responses: a reasoning summary": part("reasoning_summary_text"),
        "Responses: a custom tool's input": part("custom_tool_call_input"),
        "Responses: MCP arguments": part("mcp_call_arguments"),
        "Claude: text": claude("text_delta", "text"),
        "Claude: thinking": claude("thinking_delta", "thinking"),
        "Claude: a tool's input": claude("input_json_delta", "partial_json"),
        "Claude: a delta that is a text": [{"type": "content_block_delta", "index": 0, "delta": card}],
        "Claude: text in the first event": [
            {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": card[:7]}},
            {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": card[7:]}}],
        "Responses: an error in between": [*events[:3], {"type": "error", "message": "x"}, *events[3:]],
        "Responses: other values in between": [*events[:3], "x", None, [7], *events[3:]],
        "Responses: an event of another kind": [event, {"type": "error", "message": card}],
        "Responses: an event that is a text": [event, card],
        "Responses: a delta that is an object": [event, {**event, "delta": {"text": card}}],
        "Responses: a delta that is a list": [event, {**event, "delta": [card]}],
        "Responses: an item_id": [event, {**event, "item_id": card}],
        "Responses: an output_index that is a text": [event, {**event, "output_index": card}],
        "Responses: a content_index that is a list": [event, {**event, "content_index": [card]}],
        "Gemini: text in pieces": replies,
        "Gemini: a reply with no candidates in between": [*replies[:3], {"promptFeedback": {"a": "x"}}, *replies[3:]],
        "Gemini: other values in between": [*replies[:3], "x", None, [7], *replies[3:]],
        "Gemini: a reply with no candidates": [*gemini(), {"promptFeedback": {"a": card}}],
        "Gemini: a reply that is a text": [card, *gemini()],
        "Gemini: parts an object": gemini(*({"parts": {"text": p}} for p in pieces)),
        "Gemini: parts a text": gemini({"parts": card}),
        "Gemini: parts a number": gemini({"parts": int(card.replace(" ", ""))}),
        "Gemini: a part that is a text": gemini({"parts": [card]}),
        "Gemini: content a text": gemini(card),
        "Gemini: content a list": gemini([{"text": card}]),
        "Gemini: a role that is an object": gemini({"role": {"a": card}, "parts": []}),
        "Gemini: a candidate that is a text": [*gemini(), {"candidates": [card]}],
        "Gemini: a candidate that is a list": [*gemini(), {"candidates": [[card]]}],
        "Gemini: an index that is a list": [{"candidates": [{"index": [card], "content": {"parts": [{"text": "x"}]}}]}],
    }
