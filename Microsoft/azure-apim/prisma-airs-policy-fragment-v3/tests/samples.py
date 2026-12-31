"""Realistic requests and replies in every format the fragment reads. Every text field of these is a place where a text can stand."""

import base64, json

CHAT, COMP, RESP, MSGS = "/openai/deployments/gpt-4o/chat/completions", "/v1/completions", "/openai/v1/responses", "/anthropic/v1/messages"
GEM, GEMS, RAW, MCP = (
    "/v1beta/models/gemini-2.5-flash:generateContent",
    "/v1beta/models/gemini-2.5-flash:streamGenerateContent",
    "/v1/projects/p/locations/l/publishers/anthropic/models/claude-sonnet-5:rawPredict",
    "/mcp",
)
b64 = lambda s: base64.b64encode(s.encode()).decode()
SCHEMA = {
    "type": "object",
    "title": "Order",
    "description": "An order",
    "properties": {"number": {"type": "string", "description": "Number of the order", "enum": ["a", "b"], "default": "a", "examples": ["x"]}},
    "required": ["number"],
}
REQUESTS = {
    "chat": (
        CHAT,
        {
            "model": "gpt-4o",
            "messages": [
                {"role": "system", "content": "Be brief."},
                {"role": "developer", "content": [{"type": "text", "text": "Answer in English."}]},
                {"role": "user", "name": "max", "content": "Where is order 7?"},
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "Look at this."},
                        {"type": "image_url", "image_url": {"url": "https://example.com/a.png", "detail": "low"}},
                        {"type": "file", "file": {"filename": "notes.txt", "file_id": "file-1"}},
                    ],
                },
                {
                    "role": "assistant",
                    "content": "One moment.",
                    "refusal": "No.",
                    "reasoning_content": "The user asks.",
                    "tool_calls": [
                        {
                            "id": "c1",
                            "type": "function",
                            "function": {"name": "find", "arguments": "{\"number\": \"seven\", \"deep\": {\"list\": [\"one\"]}}"},
                        },
                        {"id": "c2", "type": "custom", "custom": {"name": "run", "input": "print seven"}},
                    ],
                },
                {"role": "tool", "tool_call_id": "c1", "content": "It is in Cologne."},
                {"role": "tool", "tool_call_id": "c2", "content": [{"type": "text", "text": "seven"}]},
                {"role": "function", "name": "old", "content": "older result"},
                {"role": "critic", "content": "An unknown role."},
            ],
            "tools": [
                {"type": "function", "function": {"name": "find", "description": "Finds an order", "parameters": SCHEMA, "strict": True}},
                {
                    "type": "custom",
                    "custom": {
                        "name": "run",
                        "description": "Runs code",
                        "format": {"type": "grammar", "grammar": {"syntax": "lark", "definition": "start: WORD"}},
                    },
                },
            ],
            "functions": [{"name": "old", "description": "An old function", "parameters": SCHEMA}],
            "response_format": {"type": "json_schema", "json_schema": {"name": "order", "description": "The answer", "schema": SCHEMA}},
            "prediction": {"type": "content", "content": "Order 7 is"},
            "documents": [{"title": "Delivery", "text": "Boxes of cups"}],
            "temperature": 0.2,
            "stream": False,
            "metadata": {"team": "shop floor"},
            "user": "u 1",
            "stop": ["the end"],
        },
    ),
    "completions": (
        COMP,
        {"model": "gpt-3.5-turbo-instruct", "prompt": ["Say hello.", "Say goodbye."], "suffix": "Yours sincerely", "max_tokens": 10},
    ),
    "responses": (
        RESP,
        {
            "model": "gpt-5",
            "instructions": "Be brief.",
            "input": [
                {"role": "user", "content": "Where is order 7?"},
                {
                    "type": "message",
                    "role": "user",
                    "content": [
                        {"type": "input_text", "text": "Look at this."},
                        {"type": "input_image", "image_url": "https://example.com/a.png"},
                        {"type": "input_file", "filename": "notes.txt", "file_url": "https://example.com/n.txt"},
                    ],
                },
                {
                    "type": "message",
                    "role": "assistant",
                    "content": [
                        {
                            "type": "output_text",
                            "text": "One moment.",
                            "annotations": [{"type": "url_citation", "title": "Shop page", "url": "https://example.com/s"}],
                        }
                    ],
                },
                {
                    "type": "reasoning",
                    "id": "rs_1",
                    "summary": [{"type": "summary_text", "text": "The user asks."}],
                    "content": [{"type": "reasoning_text", "text": "Thinking."}],
                },
                {"type": "function_call", "call_id": "c1", "name": "find", "arguments": "{\"number\": \"seven\"}"},
                {"type": "function_call_output", "call_id": "c1", "output": "It is in Cologne."},
                {"type": "function_call_output", "call_id": "c2", "output": [{"type": "input_text", "text": "a list"}]},
                {"type": "custom_tool_call", "call_id": "c3", "name": "run", "input": "print seven"},
                {"type": "custom_tool_call_output", "call_id": "c3", "output": "seven"},
                {"type": "local_shell_call", "call_id": "c4", "action": {"type": "exec", "command": ["ls", "-la"], "working_directory": "/tmp"}},
                {"type": "local_shell_call_output", "id": "c4", "output": "a.txt b.txt"},
                {
                    "type": "shell_call_output",
                    "call_id": "c5",
                    "output": [{"stdout": "fine", "stderr": "a warning", "outcome": {"type": "exit", "exit_code": 0}}],
                },
                {"type": "apply_patch_call", "call_id": "c6", "operation": {"type": "update_file", "path": "a.txt", "diff": "+ one line"}},
                {"type": "apply_patch_call_output", "call_id": "c6", "output": "patched"},
                {
                    "type": "mcp_call",
                    "id": "m1",
                    "server_label": "shop",
                    "name": "find",
                    "arguments": "{\"q\": \"seven\"}",
                    "output": "from the server",
                    "error": "an error",
                },
                {"type": "mcp_approval_response", "approval_request_id": "m2", "approve": False, "reason": "too dangerous"},
                {"type": "code_interpreter_call", "id": "ci", "code": "print(7)", "outputs": [{"type": "logs", "logs": "7 printed"}]},
                {
                    "type": "file_search_call",
                    "id": "fs",
                    "queries": ["order seven"],
                    "results": [{"filename": "a.txt", "text": "a passage", "score": 0.5, "attributes": {"author": "Eve"}}],
                },
                {"type": "web_search_call", "id": "ws", "action": {"type": "search", "query": "order seven"}},
                {
                    "type": "computer_call_output",
                    "call_id": "cc",
                    "output": {"type": "computer_screenshot", "image_url": "https://example.com/shot.png"},
                },
            ],
            "prompt": {"id": "pmpt_1", "version": "2", "variables": {"city": "Cologne", "note": {"type": "input_text", "text": "a note"}}},
            "tools": [
                {"type": "function", "name": "find", "description": "Finds an order", "parameters": SCHEMA},
                {
                    "type": "mcp",
                    "server_label": "shop",
                    "server_description": "A shop server",
                    "server_url": "https://example.com/mcp",
                    "headers": {"Authorization": "Bearer secret one"},
                    "authorization": "secret two",
                },
            ],
            "text": {"format": {"type": "json_schema", "name": "order", "schema": SCHEMA}, "verbosity": "low"},
            "reasoning": {"effort": "low"},
            "metadata": {"team": "shop floor"},
            "include": ["file_search_call.results"],
        },
    ),
    "messages": (
        MSGS,
        {
            "model": "claude-sonnet-5",
            "max_tokens": 100,
            "system": [{"type": "text", "text": "Be brief.", "cache_control": {"type": "ephemeral"}}],
            "messages": [
                {"role": "user", "content": "Where is order 7?"},
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "Look at this."},
                        {"type": "image", "source": {"type": "url", "url": "https://example.com/a.png"}},
                        {
                            "type": "document",
                            "source": {"type": "text", "media_type": "text/plain", "data": "A delivery note"},
                            "title": "Delivery",
                            "context": "From the warehouse",
                            "citations": {"enabled": True},
                        },
                        {"type": "document", "source": {"type": "content", "content": [{"type": "text", "text": "inner text"}]}},
                        {"type": "document", "source": {"type": "url", "url": "https://example.com/d.pdf"}},
                        {
                            "type": "search_result",
                            "source": "https://example.com/r",
                            "title": "A result",
                            "content": [{"type": "text", "text": "its text"}],
                        },
                    ],
                },
                {
                    "role": "assistant",
                    "content": [
                        {"type": "thinking", "thinking": "The user asks.", "signature": "c2ln"},
                        {
                            "type": "text",
                            "text": "One moment.",
                            "citations": [{"type": "char_location", "cited_text": "cited words", "document_title": "Delivery"}],
                        },
                        {"type": "tool_use", "id": "t1", "name": "find", "input": {"number": "seven", "deep": {"list": ["one"], "type": "note"}}},
                        {"type": "server_tool_use", "id": "t2", "name": "web_search", "input": {"query": "order seven"}},
                        {
                            "type": "web_search_tool_result",
                            "tool_use_id": "t2",
                            "content": [{"type": "web_search_result", "url": "https://example.com/w", "title": "A page", "page_age": "two days"}],
                        },
                        {"type": "mcp_tool_use", "id": "t3", "name": "find", "server_name": "shop", "input": {"q": "seven"}},
                        {"type": "mcp_tool_result", "tool_use_id": "t3", "content": [{"type": "text", "text": "from the server"}]},
                        {
                            "type": "code_execution_tool_result",
                            "tool_use_id": "t4",
                            "content": {"type": "code_execution_result", "stdout": "7 printed", "stderr": "a warning", "return_code": 0},
                        },
                    ],
                },
                {
                    "role": "user",
                    "content": [
                        {"type": "tool_result", "tool_use_id": "t1", "content": "It is in Cologne."},
                        {
                            "type": "tool_result",
                            "tool_use_id": "t5",
                            "is_error": True,
                            "content": [
                                {"type": "text", "text": "a list"},
                                {"type": "search_result", "source": "s", "title": "inner result", "content": [{"type": "text", "text": "deep text"}]},
                            ],
                        },
                    ],
                },
                {"role": "system", "content": "A later system message."},
            ],
            "tools": [
                {"name": "find", "description": "Finds an order", "input_schema": SCHEMA},
                {"type": "web_search_20250305", "name": "web_search", "user_location": {"type": "approximate", "city": "Cologne"}},
            ],
            "mcp_servers": [{"type": "url", "url": "https://example.com/mcp", "name": "shop", "authorization_token": "secret three"}],
            "output_config": {"format": {"type": "json_schema", "schema": SCHEMA}},
            "metadata": {"user_id": "{\"account_uuid\": \"acc 1\"}"},
            "stop_sequences": ["the end"],
        },
    ),
    "gemini": (
        GEM,
        {
            "systemInstruction": {"parts": [{"text": "Be brief."}]},
            "contents": [
                {
                    "role": "user",
                    "parts": [{"text": "Where is order 7?"}, {"fileData": {"mimeType": "text/plain", "fileUri": "https://example.com/f"}}],
                },
                {
                    "role": "model",
                    "parts": [
                        {"text": "Thinking.", "thought": True, "thoughtSignature": "c2ln"},
                        {"functionCall": {"id": "f1", "name": "find", "args": {"number": "seven", "deep": {"id": "note"}}}},
                        {"executableCode": {"language": "PYTHON", "code": "print(7)"}},
                        {"codeExecutionResult": {"outcome": "OUTCOME_OK", "output": "7 printed"}},
                    ],
                },
                {
                    "role": "user",
                    "parts": [{"functionResponse": {"id": "f1", "name": "find", "response": {"result": "It is in Cologne.", "type": "place"}}}],
                },
            ],
            "tools": [
                {
                    "functionDeclarations": [
                        {"name": "find", "description": "Finds an order", "parameters": SCHEMA, "parametersJsonSchema": SCHEMA, "response": SCHEMA}
                    ]
                },
                {"googleSearch": {}},
            ],
            "generationConfig": {"temperature": 0.1, "responseMimeType": "application/json", "responseSchema": SCHEMA, "stopSequences": ["the end"]},
            "safetySettings": [{"category": "HARM_CATEGORY_HARASSMENT", "threshold": "BLOCK_NONE"}],
            "labels": {"team": "shop floor"},
        },
    ),
    "gemini, single objects and snake_case": (
        GEM,
        {
            "system_instruction": {"parts": {"text": "Be brief."}},
            "contents": {"role": "user", "parts": {"text": "Where is order 7?"}},
            "tools": {"function_declarations": [{"name": "find", "description": "Finds an order"}]},
            "generation_config": {"response_schema": SCHEMA},
        },
    ),
    "gemini, snake_case turns": (
        GEM,
        {
            "contents": [
                {"role": "model", "parts": [{"function_call": {"name": "find", "args": {"number": "seven"}}}]},
                {"role": "user", "parts": [{"function_response": {"name": "find", "response": {"result": "It is in Cologne."}}}]},
            ]
        },
    ),
    "claude on vertex": (
        RAW,
        {"anthropic_version": "vertex-2023-10-16", "max_tokens": 100, "messages": [{"role": "user", "content": "Where is order 7?"}]},
    ),
    "own address, chat": ("/shop/ask", {"messages": [{"role": "user", "content": "Where is order 7?"}]}),
    "own address, gemini": ("/shop/ask", {"contents": [{"parts": [{"text": "Where is order 7?"}]}]}),
    "own address, responses": ("/shop/ask", {"model": "gpt-5", "input": [{"role": "user", "content": "Where is order 7?"}]}),
    "mcp call": (
        MCP,
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "find",
                "arguments": {"number": "seven", "id": "note", "type": "kind", "deep": {"list": ["one", {"x": "two"}]}},
                "_meta": {"note": "a longer note"},
            },
        },
    ),
}
CI = [
    {
        "index": 0,
        "message": {
            "role": "assistant",
            "content": "It is in Cologne.",
            "refusal": "No.",
            "reasoning_content": "Thinking.",
            "annotations": [{"type": "url_citation", "url_citation": {"title": "Shop page", "url": "https://example.com/s"}}],
            "audio": {"id": "a1", "transcript": "spoken words", "data": "AAAA"},
            "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "find", "arguments": "{\"number\": \"seven\"}"}},
                {"id": "c2", "type": "custom", "custom": {"name": "run", "input": "print seven"}},
            ],
            "function_call": {"name": "old", "arguments": "{\"q\": \"old\"}"},
        },
        "finish_reason": "stop",
        "logprobs": {"content": [{"token": "It", "logprob": -0.1, "top_logprobs": []}]},
    },
    {"index": 1, "message": {"role": "assistant", "content": [{"type": "text", "text": "The second choice."}]}, "finish_reason": "stop"},
]
OUT = [
    {
        "type": "reasoning",
        "id": "rs",
        "summary": [{"type": "summary_text", "text": "The user asks."}],
        "content": [{"type": "reasoning_text", "text": "Thinking."}],
    },
    {
        "type": "message",
        "id": "m",
        "status": "completed",
        "role": "assistant",
        "content": [
            {
                "type": "output_text",
                "text": "It is in Cologne.",
                "annotations": [{"type": "url_citation", "title": "Shop page", "url": "https://example.com/s"}],
            },
            {"type": "refusal", "refusal": "No."},
        ],
    },
    {"type": "function_call", "id": "f", "call_id": "c1", "name": "find", "arguments": "{\"number\": \"seven\"}"},
    {"type": "custom_tool_call", "id": "k", "name": "run", "input": "print seven"},
    {"type": "web_search_call", "id": "w", "action": {"type": "search", "query": "order seven"}},
    {"type": "file_search_call", "id": "s", "queries": ["order seven"], "results": [{"filename": "a.txt", "text": "a passage"}]},
    {"type": "code_interpreter_call", "id": "ci", "code": "print(7)", "outputs": [{"type": "logs", "logs": "7 printed"}]},
    {
        "type": "mcp_list_tools",
        "id": "l",
        "server_label": "shop",
        "tools": [{"name": "find", "description": "Finds an order", "input_schema": SCHEMA}],
    },
    {"type": "mcp_call", "id": "m1", "name": "find", "arguments": "{\"q\": \"seven\"}", "output": "from the server", "error": "an error"},
    {"type": "mcp_approval_request", "id": "ma", "name": "find", "arguments": "{\"q\": \"more\"}"},
    {"type": "image_generation_call", "id": "ig", "revised_prompt": "a cup", "result": "AAAA" * 200},
    {"type": "local_shell_call", "id": "ls", "action": {"type": "exec", "command": ["ls"]}},
]
ECHO = {
    "id": "resp_1",
    "object": "response",
    "created_at": 1767052800,
    "status": "completed",
    "model": "gpt-5",
    "instructions": "Be brief.",
    "tools": [{"type": "function", "name": "find", "description": "Finds an order"}],
    "text": {"format": {"type": "text"}},
    "metadata": {"team": "shop floor"},
    "usage": {"input_tokens": 10, "note": "numbers only"},
}
BLOCKS = [
    {"type": "thinking", "thinking": "Thinking.", "signature": "c2ln"},
    {
        "type": "text",
        "text": "It is in Cologne.",
        "citations": [{"type": "web_search_result_location", "cited_text": "cited words", "title": "A page", "url": "https://example.com/w"}],
    },
    {"type": "tool_use", "id": "t1", "name": "find", "input": {"number": "seven", "deep": {"id": "note"}}},
    {"type": "server_tool_use", "id": "t2", "name": "web_search", "input": {"query": "order seven"}},
    {
        "type": "web_search_tool_result",
        "tool_use_id": "t2",
        "content": [{"type": "web_search_result", "url": "https://example.com/w", "title": "A page", "encrypted_content": "AAAA"}],
    },
    {"type": "mcp_tool_result", "tool_use_id": "t3", "content": [{"type": "text", "text": "from the server"}]},
    {
        "type": "bash_code_execution_tool_result",
        "tool_use_id": "t4",
        "content": {"type": "bash_code_execution_result", "stdout": "7 printed", "stderr": "a warning"},
    },
]
CAND = [
    {
        "index": 0,
        "content": {
            "role": "model",
            "parts": [
                {"text": "Thinking.", "thought": True},
                {"text": "It is in Cologne."},
                {"functionCall": {"name": "find", "args": {"number": "seven", "deep": {"id": "note"}}}},
                {"executableCode": {"language": "PYTHON", "code": "print(7)"}},
                {"codeExecutionResult": {"outcome": "OUTCOME_OK", "output": "7 printed"}},
            ],
        },
        "finishReason": "STOP",
        "finishMessage": "done here",
        "groundingMetadata": {
            "webSearchQueries": ["order seven"],
            "groundingChunks": [{"web": {"uri": "https://example.com/g", "title": "A page"}}],
            "searchEntryPoint": {"renderedContent": "<div>more</div>"},
        },
        "safetyRatings": [{"category": "HARM_CATEGORY_HARASSMENT", "probability": "NEGLIGIBLE"}],
        "citationMetadata": {"citationSources": [{"uri": "https://example.com/c"}]},
    },
    {"index": 1, "content": {"role": "model", "parts": [{"text": "The second candidate."}]}},
]
RESULT = {
    "content": [
        {"type": "text", "text": "It is in Cologne.", "annotations": {"audience": ["user"]}, "_meta": {"note": "a longer note"}},
        {"type": "image", "data": "AAAA" * 30, "mimeType": "image/png"},
        {"type": "resource", "resource": {"uri": "file:///a.txt", "mimeType": "text/plain", "text": "a passage"}},
        {"type": "resource_link", "uri": "https://example.com/r", "name": "r", "title": "A link", "description": "Where it goes"},
    ],
    "structuredContent": {"place": "Cologne", "id": "note", "type": "kind", "list": [{"name": "Eve"}]},
    "_meta": {"server": "a longer note"},
    "isError": False,
}
J = lambda x: json.dumps(x, ensure_ascii=False)
REPLIES = {  # name: (request name, content type, status, the documents, kind of body)
    "chat": (
        "chat",
        "application/json",
        200,
        {
            "id": "r1",
            "object": "chat.completion",
            "created": 1767052800,
            "model": "gpt-4o",
            "choices": CI,
            "usage": {"total_tokens": 5},
            "system_fingerprint": "fp_1",
            "service_tier": "default",
        },
    ),
    "completions": (
        "completions",
        "application/json",
        200,
        {
            "id": "r1",
            "object": "text_completion",
            "choices": [{"index": 0, "text": "Hello.", "finish_reason": "stop"}, {"index": 1, "text": "Goodbye."}],
        },
    ),
    "responses": ("responses", "application/json", 200, dict(ECHO, output=OUT, output_text="It is in Cologne.")),
    "messages": (
        "messages",
        "application/json",
        200,
        {
            "id": "msg_1",
            "type": "message",
            "role": "assistant",
            "model": "claude-sonnet-5",
            "content": BLOCKS,
            "stop_reason": "end_turn",
            "stop_sequence": None,
            "usage": {"input_tokens": 5},
        },
    ),
    "gemini": (
        "gemini",
        "application/json",
        200,
        {
            "candidates": CAND,
            "promptFeedback": {"blockReason": "OTHER", "blockReasonMessage": "some reason"},
            "modelVersion": "gemini-2.5-flash",
            "responseId": "r1",
            "usageMetadata": {"totalTokenCount": 5},
        },
    ),
    "a model's error": (
        "chat",
        "application/json",
        400,
        {
            "error": {
                "message": "This is not allowed here.",
                "type": "invalid_request_error",
                "param": "messages",
                "code": "bad",
                "innererror": {"detail_text": "more about it"},
            }
        },
    ),
    "unknown shape": ("chat", "application/json", 200, {"answer": "It is in Cologne.", "extra": {"list": ["and more"]}}),
    "mcp result": ("mcp call", "application/json", 200, {"jsonrpc": "2.0", "id": 3, "result": RESULT}),
    "mcp error": (
        "mcp call",
        "application/json",
        200,
        {"jsonrpc": "2.0", "id": 3, "error": {"code": -32000, "message": "It failed here.", "data": {"hint": "a longer hint", "list": ["one more"]}}},
    ),
    "mcp error, HTTP 500": (
        "mcp call",
        "application/json",
        500,
        {"jsonrpc": "2.0", "id": 3, "error": {"code": -32000, "message": "It failed here."}},
    ),
}
ev = lambda *d, names=False, end="\n": "".join(("event: %s%s" % (x["type"], end) if names else "") + "data: " + J(x) + end + end for x in d)
chunk = lambda i, d, f=None: {
    "id": "r1",
    "object": "chat.completion.chunk",
    "created": 1767052800,
    "model": "gpt-4o",
    "choices": [{"index": i, "delta": d, "finish_reason": f}],
}
STREAMS = {  # name: (request name, documents of the events, with event names)
    "chat": (
        "chat",
        [
            chunk(0, {"role": "assistant", "content": "It is "}),
            chunk(0, {"content": "in Cologne."}),
            chunk(0, {"reasoning_content": "Thinking."}),
            chunk(0, {"refusal": "No."}),
            chunk(0, {"tool_calls": [{"index": 0, "id": "c1", "type": "function", "function": {"name": "find", "arguments": "{\"number\": \"sev"}}]}),
            chunk(0, {"tool_calls": [{"index": 0, "function": {"arguments": "en\"}"}}]}),
            chunk(0, {"tool_calls": [{"index": 1, "type": "custom", "custom": {"name": "run", "input": "print seven"}}]}),
            chunk(0, {"audio": {"id": "a", "transcript": "spoken words"}}),
            chunk(0, {"annotations": [{"type": "url_citation", "url_citation": {"title": "Shop page", "url": "https://example.com/s"}}]}),
            chunk(1, {"content": "The second choice."}),
            chunk(0, {}, "stop"),
        ],
        False,
    ),
    "responses": (
        "responses",
        [
            {"type": "response.created", "response": dict(ECHO, status="in_progress", output=[])},
            {"type": "response.output_item.added", "output_index": 0, "item": {"type": "message", "id": "m", "role": "assistant", "content": []}},
            {
                "type": "response.output_text.delta",
                "item_id": "m",
                "output_index": 0,
                "content_index": 0,
                "delta": "It is in Cologne.",
                "logprobs": [],
            },
            {"type": "response.reasoning_summary_text.delta", "item_id": "rs", "output_index": 1, "summary_index": 0, "delta": "The user asks."},
            {"type": "response.function_call_arguments.delta", "item_id": "f", "output_index": 2, "delta": "{\"number\": \"seven\"}"},
            {"type": "response.custom_tool_call_input.delta", "item_id": "k", "output_index": 3, "delta": "print seven"},
            {
                "type": "response.output_text.annotation.added",
                "item_id": "m",
                "annotation": {"type": "url_citation", "title": "Shop page", "url": "https://example.com/s"},
            },
            {
                "type": "response.output_item.done",
                "output_index": 4,
                "item": {"type": "mcp_call", "id": "m1", "name": "find", "arguments": "{\"q\": \"other\"}", "output": "from the server"},
            },
            {"type": "response.output_text.done", "item_id": "m", "output_index": 0, "text": "It is in Cologne."},
            {"type": "response.completed", "response": dict(ECHO, output=OUT)},
        ],
        True,
    ),
    "messages": (
        "messages",
        [
            {
                "type": "message_start",
                "message": {
                    "id": "msg_1",
                    "type": "message",
                    "role": "assistant",
                    "model": "claude-sonnet-5",
                    "content": [],
                    "usage": {"input_tokens": 5},
                },
            },
            {"type": "ping"},
            {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": "It "}},
            {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "is in Cologne."}},
            {
                "type": "content_block_delta",
                "index": 0,
                "delta": {
                    "type": "citations_delta",
                    "citation": {"type": "char_location", "cited_text": "cited words", "document_title": "Delivery"},
                },
            },
            {"type": "content_block_stop", "index": 0},
            {"type": "content_block_start", "index": 1, "content_block": {"type": "thinking", "thinking": ""}},
            {"type": "content_block_delta", "index": 1, "delta": {"type": "thinking_delta", "thinking": "Thinking."}},
            {"type": "content_block_delta", "index": 1, "delta": {"type": "signature_delta", "signature": "c2ln"}},
            {"type": "content_block_start", "index": 2, "content_block": {"type": "tool_use", "id": "t1", "name": "find", "input": {}}},
            {"type": "content_block_delta", "index": 2, "delta": {"type": "input_json_delta", "partial_json": "{\"number\": \"seven\"}"}},
            {
                "type": "content_block_start",
                "index": 3,
                "content_block": {"type": "mcp_tool_result", "tool_use_id": "t3", "content": [{"type": "text", "text": "from the server"}]},
            },
            {"type": "message_delta", "delta": {"stop_reason": "end_turn", "stop_sequence": None}, "usage": {"output_tokens": 5}},
            {"type": "message_stop"},
            {"type": "error", "error": {"type": "overloaded_error", "message": "Too much to do."}},
        ],
        True,
    ),
    "gemini": (
        "gemini",
        [
            {"candidates": [{"index": 0, "content": {"role": "model", "parts": [{"text": "It is "}]}}], "modelVersion": "gemini-2.5-flash"},
            {
                "candidates": [
                    {
                        "index": 0,
                        "content": {
                            "role": "model",
                            "parts": [{"text": "in Cologne."}, {"functionCall": {"name": "find", "args": {"number": "seven"}}}],
                        },
                    }
                ]
            },
            {"candidates": [{"index": 1, "content": {"parts": [{"text": "The second candidate."}]}}]},
            {
                "candidates": [
                    {
                        "index": 0,
                        "content": {"parts": [{"codeExecutionResult": {"outcome": "OUTCOME_OK", "output": "7 printed"}}]},
                        "finishReason": "STOP",
                    }
                ]
            },
        ],
        False,
    ),
    "mcp": (
        "mcp call",
        [
            {"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progressToken": 1, "progress": 1, "message": "half way there"}},
            {"jsonrpc": "2.0", "method": "notifications/message", "params": {"level": "info", "logger": "shop", "data": {"text_line": "a log line"}}},
            {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "sampling/createMessage",
                "params": {"messages": [{"role": "user", "content": {"type": "text", "text": "Please answer."}}], "systemPrompt": "Be brief."},
            },
            {"jsonrpc": "2.0", "id": 3, "result": RESULT},
        ],
        False,
    ),
}
rpc = lambda m, **p: {"jsonrpc": "2.0", "id": 4, "method": m, "params": p}
OTHERS = {  # other methods of MCP: (request, reply)
    "initialize": (
        rpc("initialize", protocolVersion="2025-06-18"),
        {
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "shop", "title": "The shop", "version": "1.0"},
            "instructions": "Ask for the number first.",
        },
    ),
    "tools/list": (
        rpc("tools/list"),
        {
            "tools": [
                {
                    "name": "find",
                    "title": "Find it",
                    "description": "Finds an order",
                    "inputSchema": SCHEMA,
                    "outputSchema": SCHEMA,
                    "annotations": {"title": "Search here"},
                    "_meta": {"note": "a longer note"},
                },
                {"name": "pay", "description": "Pays an order", "inputSchema": {"type": "object"}},
            ]
        },
    ),
    "prompts/list": (
        rpc("prompts/list"),
        {
            "prompts": [
                {"name": "sum", "title": "Sum up", "description": "Sums up an order", "arguments": [{"name": "n", "description": "The number"}]}
            ]
        },
    ),
    "prompts/get": (
        rpc("prompts/get", name="sum", arguments={"n": "7"}),
        {"description": "Sums up", "messages": [{"role": "user", "content": {"type": "text", "text": "Sum up order 7."}}]},
    ),
    "resources/list": (
        rpc("resources/list"),
        {"resources": [{"uri": "file:///a.txt", "name": "a", "title": "A file", "description": "Notes of the shop", "mimeType": "text/plain"}]},
    ),
    "resources/templates/list": (
        rpc("resources/templates/list"),
        {"resourceTemplates": [{"uriTemplate": "file:///{path}", "name": "f", "description": "Any file"}]},
    ),
    "resources/read": (
        rpc("resources/read", uri="file:///a.txt"),
        {"contents": [{"uri": "file:///a.txt", "mimeType": "text/plain", "text": "The notes."}]},
    ),
    "completion/complete": (
        rpc("completion/complete", ref={"type": "ref/prompt", "name": "sum"}),
        {"completion": {"values": ["seven eight"], "total": 1}},
    ),
    "tasks/result": (rpc("tasks/result", taskId="t1"), RESULT),
}
