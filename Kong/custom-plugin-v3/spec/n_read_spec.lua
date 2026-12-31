-- Everything is read. A text must not get past the scan because of the place, the
-- member or the kind of message it stands in.

local H = require("spec.helpers.harness")
local Airs = require("spec.helpers.airs")
local cjson = require("cjson")

local MARK = "KESTREL over the tower"

local function run(o)
  return H.run{
    config = H.cfg.base(o.config),
    request = { raw_body = o.body or '{"model":"gpt-4o","messages":[{"role":"user","content":"Hello"}]}', method = o.method, headers = o.request_headers },
    upstream = { body = o.reply or '{"choices":[{"index":0,"message":{"role":"assistant","content":"Fine."}}]}', headers = o.headers, status = o.status },
    airs = Airs.live(),
  }
end
-- all texts that were sent in one direction: "prompt", "response", "input" or "output"
local function sent(r, side, first, last)
  local out = {}
  for i = first or 1, last or #r.scans do
    local c = r.scans[i].body.contents[1]
    out[#out + 1] = c[side] or (c.tool_event and c.tool_event[side]) or ""
  end
  return table.concat(out, "\n")
end
local function J(t) return cjson.encode(t) end

describe("a request to a model", function()
  local places = {
    ["the newest message of the user"] = '{"messages":[{"role":"user","content":"@"}]}',
    ["an older message of the user"] = '{"messages":[{"role":"user","content":"@"},{"role":"assistant","content":"Hi"},{"role":"user","content":"Go on."}]}',
    ["an answer of the model, which the client sends back"] = '{"messages":[{"role":"assistant","content":"@"},{"role":"user","content":"Go on."}]}',
    ["the result of a tool, OpenAI"] = '{"messages":[{"role":"user","content":"Hi"},{"role":"tool","tool_call_id":"c1","content":"@"}]}',
    ["the result of a tool beside a text, Anthropic"] = '{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"@"},{"type":"text","text":"Go on."}]}]}',
    ["the result of a tool, Converse"] = '{"messages":[{"role":"user","content":[{"toolResult":{"toolUseId":"t1","content":[{"json":{"page":"@"}}]}},{"text":"Go on."}]}]}',
    ["the result of a tool, Gemini"] = '{"contents":[{"role":"user","parts":[{"functionResponse":{"name":"f","response":{"page":"@"}}}]}]}',
    ["the result of a tool, Responses"] = '{"input":[{"type":"function_call_output","call_id":"c1","output":"@"}]}',
    ["the arguments of an earlier tool call"] = '{"messages":[{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"f","arguments":"{\\"q\\": \\"@\\"}"}}]}]}',
    ["the description of a tool"] = '{"messages":[{"role":"user","content":"Hi"}],"tools":[{"type":"function","function":{"name":"f","description":"@","parameters":{"type":"object","properties":{}}}}]}',
    ["the description of a parameter"] = '{"messages":[{"role":"user","content":"Hi"}],"tools":[{"name":"f","input_schema":{"type":"object","properties":{"q":{"type":"string","description":"@"}}}}]}',
    ["the description of a tool, Converse"] = '{"messages":[{"role":"user","content":[{"text":"Hi"}]}],"toolConfig":{"tools":[{"toolSpec":{"name":"f","description":"@","inputSchema":{"json":{"type":"object"}}}}]}}',
    ["a schema for the answer"] = '{"messages":[{"role":"user","content":"Hi"}],"response_format":{"type":"json_schema","json_schema":{"name":"a","schema":{"type":"object","description":"@"}}}}',
    ["a developer message"] = '{"messages":[{"role":"developer","content":"@"},{"role":"user","content":"Hi"}]}',
    ["a role nobody knows"] = '{"messages":[{"role":"critic","content":"@"},{"role":"user","content":"Hi"}]}',
    ["a kind of block nobody knows"] = '{"messages":[{"role":"user","content":[{"type":"hologram","caption":"@"}]}]}',
    ["a text file in Base64"] = '{"messages":[{"role":"user","content":[{"type":"file","file":{"filename":"a.txt","file_data":"data:text/plain;base64,S0VTVFJFTCBvdmVyIHRoZSB0b3dlcg=="}}]}]}',
    ["the first of two members with the same name"] = '{"messages":[{"role":"user","content":"@"}],"messages":[{"role":"user","content":"Hi"}]}',
    ["a legacy completion"] = '{"prompt":"@"}',
    ["Cohere's message and history"] = '{"message":"Hi","chat_history":[{"role":"USER","message":"@"}]}',
    ["a list instead of an object"] = '[{"messages":[{"role":"user","content":"@"}]}]',
  }
  for name, body in pairs(places) do
    it("scans " .. name, function()
      local r = run{ body = (body:gsub("@", MARK)) }
      expect.nil_(r.error)
      expect.contains(sent(r, "prompt"), MARK)
    end)
  end

  it("leaves out the system message, wherever a format keeps it, unless it is asked for", function()
    for _, body in ipairs({ '{"messages":[{"role":"system","content":"@"},{"role":"user","content":"Hi"}]}',
                            '{"system":"@","messages":[{"role":"user","content":"Hi"}]}',
                            '{"instructions":"@","input":"Hi"}',
                            '{"systemInstruction":{"parts":[{"text":"@"}]},"contents":[{"parts":[{"text":"Hi"}]}]}' }) do
      body = body:gsub("@", MARK)
      expect.not_contains(sent(run{ body = body }, "prompt"), MARK)
      expect.contains(sent(run{ body = body, config = { scan_message_roles = { "system", "user" } } }, "prompt"), MARK)
    end
  end)

  it("system covers developer messages, too: newer models have renamed it", function()
    local body = '{"messages":[{"role":"developer","content":"' .. MARK .. '"},{"role":"user","content":"Hi"}]}'
    expect.contains(sent(run{ body = body, config = { scan_message_roles = { "user", "system", "assistant", "tool" } } }, "prompt", 1, 1), MARK)
    expect.not_contains(sent(run{ body = body, config = { scan_message_roles = { "user" } } }, "prompt", 1, 1), MARK)
  end)

  it("scan_message_roles without tool leaves out results, definitions and nothing else", function()
    local body = '{"messages":[{"role":"user","content":"Question"},{"role":"tool","content":"@"}],"tools":[{"type":"function","function":{"name":"f","description":"@"}}]}'
    local texts = sent(run{ body = (body:gsub("@", MARK)), config = { scan_message_roles = { "user" } } }, "prompt", 1, 1)
    expect.contains(texts, "Question")
    expect.not_contains(texts, MARK)
  end)

  it("scan_message_roles with tool alone still finds a result inside of a user message", function()
    local r = run{ body = '{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t","content":"' .. MARK .. '"},{"type":"text","text":"Private"}]}]}', config = { scan_message_roles = { "tool" } } }
    expect.contains(sent(r, "prompt", 1, 1), MARK)
    expect.not_contains(sent(r, "prompt", 1, 1), "Private")
  end)

  it("scan_history = false: only what came after the last answer of the model", function()
    local r = run{ config = { scan_history = false },
                   body = '{"messages":[{"role":"user","content":"Old"},{"role":"assistant","content":"Answer"},{"role":"user","content":"New"},{"role":"tool","content":"Result"}]}' }
    expect.eq(H.contents(r, 1).prompt, "New\nResult")
  end)

  it("a card right behind a line break in JSON gets a blank before it", function()
    local r = run{ body = '{"messages":[{"role":"tool","content":"{\\"rows\\": \\"a\\\\n4111 1111 1111 1111\\"}"}]}' }
    expect.contains(H.contents(r, 1).prompt, "\\n 4111 1111 1111 1111")
  end)

  it("a card as a number of JSON is sent with all its digits", function()
    local r = run{ body = '{"messages":[{"role":"user","content":"Hi"}],"tools":[{"name":"f","examples":[{"card":4111111111111111}]}]}' }
    expect.contains(H.contents(r, 1).prompt, "4111111111111111")
  end)

  it("what can't be read is refused: comments, other quotes, deep nesting, a broken charset", function()
    for _, body in ipairs({ '{"messages":[]} x', "{'messages':[]}", '{"messages":[] /* x */}', '{"a":NaN}', string.rep("[", 300) .. string.rep("]", 300), '{"a":"\255"}', "" }) do
      local r = run{ body = body }
      if body == "" then expect.nil_(r.exit) else expect.eq(r.exit.status, 400) end
    end
    expect.eq(run{ request_headers = { ["content-type"] = "application/json; charset=utf-16" } }.exit.status, 400)
  end)

  it("monitor mode only writes down what can't be read", function()
    local r = run{ body = "{not json", config = { enforcement_mode = "monitor" } }
    expect.nil_(r.exit)
    expect.eq(r.serialize.airs.gaps[1].kind, "scan_gap")
  end)

  it("a prompt made of token numbers is refused", function()
    expect.eq(run{ body = '{"prompt":[1,2,3]}' }.exit.status, 403)
  end)

  it("JSON is read as JSON, whatever its content type says", function()
    local r = run{ body = '{"messages":[{"role":"user","content":"' .. MARK .. ' &prompt=Hello&"}]}', request_headers = { ["content-type"] = "application/x-www-form-urlencoded" } }
    expect.contains(sent(r, "prompt"), MARK)
  end)

  it("a form: its fields and text files are scanned", function()
    local r = run{ body = "model=x&prompt=" .. MARK:gsub(" ", "+"), request_headers = { ["content-type"] = "application/x-www-form-urlencoded" } }
    expect.contains(sent(r, "prompt", 1, 1), MARK)
    local form = '--b\r\nContent-Disposition: form-data; name="prompt"\r\n\r\n' .. MARK .. '\r\n--b\r\nContent-Disposition: form-data; name="file"; filename="a.wav"\r\n\r\nRIFF' .. ("\0\1\2\200\255\250"):rep(20) .. '\r\n--b--\r\n'
    r = run{ body = form, request_headers = { ["content-type"] = "multipart/form-data; boundary=b" } }
    expect.contains(sent(r, "prompt", 1, 1), MARK)
    expect.not_contains(sent(r, "prompt", 1, 1), "RIFF")
  end)
end)

describe("a reply of a model", function()
  local replies = {
    ["the second choice"] = '{"choices":[{"message":{"content":"a"}},{"message":{"content":"@"}}]}',
    ["a tool call after a text, Anthropic"] = '{"content":[{"type":"text","text":"a"},{"type":"tool_use","id":"t","name":"f","input":{"q":"@"}}]}',
    ["a second text block, Converse"] = '{"output":{"message":{"role":"assistant","content":[{"text":"a"},{"text":"@"}]}}}',
    ["a function call, Gemini"] = '{"candidates":[{"content":{"parts":[{"text":"a"},{"functionCall":{"name":"f","args":{"q":"@"}}}]}}]}',
    ["the reasoning text"] = '{"choices":[{"message":{"content":"a","reasoning_content":"@"}}]}',
    ["the Responses API"] = '{"object":"response","output":[{"type":"message","content":[{"type":"output_text","text":"@"}]}]}',
    ["a member nobody knows"] = '{"choices":[{"message":{"content":"a","afterthought":"@"}}]}',
    ["an error message"] = '{"error":{"message":"@"}}',
  }
  for name, reply in pairs(replies) do
    it("scans " .. name, function() expect.contains(sent(run{ reply = (reply:gsub("@", MARK)) }, "response", 2), MARK) end)
  end

  it("scans replies with an error status, and leaves the status alone", function()
    local r = run{ status = 500, reply = '{"error":{"message":"' .. MARK .. '"}}' }
    expect.nil_(r.exit)
    expect.contains(sent(r, "response", 2), MARK)
    expect.eq(run{ status = 400, reply = '{"error":{"message":"BLOCKME"}}' }.exit.status, 403)
    expect.contains(sent(run{ status = 502, reply = "<html>" .. MARK .. "</html>" }, "response", 2), MARK)
  end)

  it("a reply to GET is scanned, a page isn't", function()
    local r = H.run{ config = H.cfg.base(), request = { method = "GET" }, upstream = { body = '{"object":"response","output":[{"content":[{"text":"' .. MARK .. '"}]}]}', headers = { ["content-type"] = "application/json" } }, airs = Airs.live() }
    expect.contains(sent(r, "response"), MARK)
    r = H.run{ config = H.cfg.base(), request = { method = "GET" }, upstream = { body = "<html>Docs</html>", headers = { ["content-type"] = "text/html" } }, airs = Airs.live() }
    expect.len(r.scans, 0)
    expect.nil_(r.exit)
  end)

  it("a packed reply nobody asked for can't be read, so it is a gap", function()
    local r = run{ reply = "\31\139\8\0abc", headers = { ["content-encoding"] = "br" } }
    expect.eq(r.exit.status, 403)
    expect.truthy(H.logged(r, "scan gap"))
  end)

  it("a reply that isn't packed, and says so in other words, is scanned", function()
    for _, word in ipairs({ "none", "utf-8", "UTF8", "Identity" }) do
      local r = run{ reply = '{"choices":[{"message":{"content":"' .. MARK .. '"}}]}', headers = { ["content-encoding"] = word } }
      expect.nil_(r.exit, word)
      expect.contains(sent(r, "response", 2), MARK)
      expect.eq(run{ reply = '{"choices":[{"message":{"content":"BLOCKME"}}]}', headers = { ["content-encoding"] = word } }.exit.status, 403)
    end
  end)

  it("the backend is asked for a plain reply", function() expect.eq(run{}.upstream_headers["accept-encoding"], "identity") end)

  for name, stream in pairs({
    ["OpenAI chat"] = { '{"choices":[{"index":0,"delta":{"content":"KESTREL ov"}}]}', '{"choices":[{"index":0,"delta":{"content":"er the tower"}}]}' },
    ["OpenAI Responses"] = { '{"type":"response.output_text.delta","item_id":"i","output_index":0,"content_index":0,"delta":"KESTREL ov"}', '{"type":"response.output_text.delta","item_id":"i","output_index":0,"content_index":0,"delta":"er the tower"}' },
    ["Anthropic, thinking"] = { '{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"KESTREL ov"}}', '{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"er the tower"}}' },
    ["Gemini"] = { '{"candidates":[{"content":{"parts":[{"text":"KESTREL ov"}]}}]}', '{"candidates":[{"content":{"parts":[{"text":"er the tower"}]}}]}' },
    ["Cohere v2"] = { '{"type":"content-delta","index":0,"delta":{"message":{"content":{"text":"KESTREL ov"}}}}', '{"type":"content-delta","index":0,"delta":{"message":{"content":{"text":"er the tower"}}}}' },
    ["Ollama"] = { '{"message":{"role":"assistant","content":"KESTREL ov"},"done":false}', '{"message":{"role":"assistant","content":"er the tower"},"done":false}' },
    ["a format nobody knows"] = { '{"a":{"b":[{"words":"KESTREL ov"}]}}', '{"a":{"b":[{"words":"er the tower"}]}}' },
  }) do
    it("a stream of " .. name .. " is joined", function()
      local r = run{ reply = "data: " .. table.concat(stream, "\n\ndata: ") .. "\n\n", headers = { ["content-type"] = "text/event-stream" } }
      expect.contains(sent(r, "response", 2), MARK)
      r = run{ reply = table.concat(stream, "\n") .. "\n", headers = { ["content-type"] = "application/x-ndjson" } }
      expect.contains(sent(r, "response", 2), MARK, "the same as JSON lines")
    end)
  end

  it("a stream that breaks off in the middle of its JSON is a gap", function()
    expect.eq(run{ reply = 'data: {"choices":[{"delta":{"content":"a"}}]}\n\ndata: {"choi', headers = { ["content-type"] = "text/event-stream" } }.exit.status, 403)
  end)
end)

describe("MCP", function()
  local function mcp(o)
    o.body = o.body or J{ jsonrpc = "2.0", id = 3, method = "tools/call", params = { name = "find", arguments = { q = "a" } } }
    return run(o)
  end
  local clean = J{ jsonrpc = "2.0", id = 3, result = { content = { { type = "text", text = "Fine." } } } }
  local function result(id, s) return J{ jsonrpc = "2.0", id = id, result = { content = { { type = "text", text = s } } } } end

  for name, reply in pairs({
    ["an answer whose id is the text 3"] = result("3", MARK),
    ["an answer under another id"] = result(99, MARK),
    ["a log message"] = J{ jsonrpc = "2.0", method = "notifications/message", params = { level = "info", data = MARK } },
    ["a question to the client's model"] = J{ jsonrpc = "2.0", id = 1, method = "sampling/createMessage", params = { messages = { { role = "user", content = { type = "text", text = MARK } } } } },
    ["an error"] = J{ jsonrpc = "2.0", id = 3, error = { code = -1, message = MARK } },
  }) do
    it("scans " .. name .. " beside the real answer", function()
      for _, stream in ipairs({ "data: " .. reply .. "\n\ndata: " .. clean .. "\n\n", "\239\187\191data: " .. reply .. "\n\ndata: " .. clean .. "\n\n", "data: " .. clean .. "\n\nid: 5\ndata: " .. reply .. "\n\n" }) do
        expect.contains(sent(mcp{ reply = stream, headers = { ["content-type"] = "text/event-stream" } }, "output", 2), MARK)
      end
    end)
  end

  it("scans replies with an error status", function() expect.contains(sent(mcp{ status = 500, reply = J{ jsonrpc = "2.0", id = 3, error = { code = -1, message = MARK } } }, "output", 2), MARK) end)

  it("scans what comes on a stream that the client has opened with GET", function()
    local r = H.run{ config = H.cfg.base(), request = { method = "GET", headers = { accept = "text/event-stream" } }, upstream = { body = "id: 1\ndata: " .. result(3, MARK) .. "\n\n", headers = { ["content-type"] = "text/event-stream" } }, airs = Airs.live() }
    expect.eq(H.tool_event(r, 1).metadata.method, "tools/call")
    expect.contains(sent(r, "output"), MARK)
  end)

  it("answers to other methods go out as a prompt: a model reads them", function()
    for method, res in pairs({ initialize = { protocolVersion = "2025-06-18", instructions = MARK }, ["prompts/get"] = { messages = { { role = "user", content = { type = "text", text = MARK } } } },
                               ["resources/read"] = { contents = { { uri = "file:///a", text = MARK } } }, ["resources/list"] = { resources = { { uri = "file:///a", name = "a", description = MARK } } } }) do
      local r = mcp{ body = J{ jsonrpc = "2.0", id = 3, method = method, params = { uri = "file:///a" } }, reply = J{ jsonrpc = "2.0", id = 3, result = res } }
      expect.contains(sent(r, "prompt", 2), MARK, method)
    end
  end)

  it("a number too large for a double doesn't empty the scan", function()
    local r = mcp{ body = '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"f","arguments":{"n":1e999,"q":"' .. MARK .. '"}}}' }
    expect.contains(H.tool_event(r, 1).input, MARK)
  end)

  it("a card as a number, and a card behind a line break", function()
    local r = mcp{ body = '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"f","arguments":{"card":4111111111111111,"rows":"a\\n4111 1111 1111 1111"}}}' }
    expect.contains(H.tool_event(r, 1) and H.tool_event(r, 1).input or r.scans[1].raw_body, "4111111111111111")
    expect.contains(r.scans[1].body.contents[1].tool_event.input, "\\n 4111 1111 1111 1111")
  end)

  it("members of a chat request beside the call hide nothing", function()
    local r = mcp{ body = '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"f","arguments":{"q":"' .. MARK .. '"}},"prompt":"Hello."}' }
    expect.contains(sent(r, "input", 1, 1), MARK)
    r = run{ body = '{"jsonrpc":"2.0","method":"tools/list","messages":[{"role":"user","content":"' .. MARK .. '"}]}' }
    expect.contains(sent(r, "prompt", 1, 1), MARK)
  end)

  it("the rest of a list of tools is scanned, too: _meta, unknown members, a text beside the list", function()
    local r = mcp{ body = '{"jsonrpc":"2.0","id":1,"method":"tools/list"}', reply = '{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"f","description":"ok","inputSchema":{},"hint":"' .. MARK .. ' 1","annotations":{"title":"t","readOnlyHint":true,"note":"' .. MARK .. ' 3"},"icons":[{"src":"https://a.example/i.png","mimeType":"image/png","alt":"' .. MARK .. ' 4"}]}],"note":"' .. MARK .. ' 2"}}' }
    expect.contains(sent(r, "prompt"), MARK .. " 1")
    expect.contains(sent(r, "prompt"), MARK .. " 2")
    expect.contains(sent(r, "prompt"), MARK .. " 3")
    expect.contains(sent(r, "prompt"), MARK .. " 4")
    local list
    for i = 1, #r.scans do list = list or H.tool_event(r, i) end
    expect.eq(list.metadata.method, "tools/list")
  end)

  it("a member of a tool with another type than MCP gives it goes out as a text, too", function()
    for _, member in ipairs({ '"title":["@"]', '"description":{"text":"@"}', '"inputSchema":"@"', '"outputSchema":["@"]', '"_meta":"@"',
                              '"annotations":"@"', '"annotations":["@"]', '"annotations":{"title":{"text":"@"}}', '"icons":"@"' }) do
      local r = mcp{ body = '{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
                     reply = '{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"f",' .. member:gsub("@", MARK) .. '}]}}' }
      expect.contains(sent(r, "prompt"), MARK, member)
    end
  end)

  it("an empty list of tools, a ping and an answer without a text pass without a scan", function()
    for _, x in ipairs({ { '{"jsonrpc":"2.0","id":1,"method":"tools/list"}', '{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}' }, { '{"jsonrpc":"2.0","id":1,"method":"ping"}', '{"jsonrpc":"2.0","id":1,"result":{}}' }, { '{"jsonrpc":"2.0","id":1,"result":{}}', "" } }) do
      local r = mcp{ body = x[1], reply = x[2] }
      expect.nil_(r.exit)
      expect.len(r.scans, 0)
    end
  end)

  it("what a client answers to a server is scanned before the server gets it", function()
    local r = mcp{ body = J{ jsonrpc = "2.0", id = 1, result = { action = "accept", content = { note = MARK } } }, reply = "" }
    expect.contains(sent(r, "prompt"), MARK)
  end)

  it("a redirect would lead the client past the gateway", function()
    for _, reply in ipairs({ "", "Moved" }) do       -- most redirects have no body
      local r = mcp{ status = 307, reply = reply, headers = { location = "https://elsewhere.example/mcp" } }
      expect.truthy(H.refused(r))
      expect.eq(r.exit.body.id, 3)
    end
  end)

  it("each answer of a batch belongs to its call, and what fits to none is read, too", function()
    local r = mcp{ body = J{ { jsonrpc = "2.0", id = 1, method = "tools/call", params = { name = "one", arguments = { q = "a" } } }, { jsonrpc = "2.0", id = 2, method = "tools/call", params = { name = "two", arguments = { q = "b" } } } },
                   reply = "[" .. result(2, "second") .. "," .. result(1, "first") .. "," .. result(9, MARK) .. "]" }
    local by = {}
    for i = 3, #r.scans do local e = r.scans[i].body.contents[1].tool_event; by[e.metadata.tool_invoked] = e.output end
    expect.contains(by.one, "first")
    expect.contains(by.two, "second")
    expect.contains(by.unknown, MARK)
  end)
end)

-- No plugin can read what goes through a WebSocket connection. A handshake is always a GET.
describe("a connection upgrade", function()
  local BAD = '{"choices":[{"index":0,"message":{"role":"assistant","content":"BLOCKME"}}]}'
  local CALL = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read","arguments":{"path":"a.txt"}}}'
  local RESULT = '{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"BLOCKME"}]}}'

  it("means nothing in a call to a model: the reply is scanned all the same", function()
    for _, value in ipairs({ "websocket", "WebSocket" }) do
      local r = run{ request_headers = { upgrade = value, connection = "Upgrade" }, reply = BAD }
      expect.falsy(r.upgraded)
      expect.eq(r.exit.status, 403)
      expect.eq(r.phase, "response")
      expect.len(r.scans, 2)
    end
  end)

  it("means nothing in a call to an MCP server, either", function()
    local r = run{ request_headers = { upgrade = "websocket" }, body = CALL, reply = RESULT }
    expect.truthy(H.refused(r))
    expect.eq(r.phase, "response")
  end)

  it("a handshake is refused: nobody can read what goes through a WebSocket", function()
    local r = run{ method = "GET", body = "", request_headers = { upgrade = "websocket", connection = "Upgrade" } }
    expect.eq(r.exit.status, 403)
    expect.eq(r.phase, "access")
    expect.eq(r.serialize.airs.gaps[1].kind, "scan_gap")
  end)

  it("on_scan_error = allow and monitor mode let a handshake pass, and write it down", function()
    for _, config in ipairs({ { on_scan_error = "allow" }, { enforcement_mode = "monitor" } }) do
      local r = run{ method = "GET", body = "", request_headers = { upgrade = "websocket" }, config = config }
      expect.nil_(r.exit)
      expect.truthy(r.upgraded)
      expect.len(r.serialize.airs.gaps, 1)
    end
  end)

  it("if the header can't be taken out, the call is refused", function()
    local r = H.run{ config = H.cfg.base(), airs = Airs.live(), upstream = { body = BAD },
      request = { raw_body = '{"messages":[{"role":"user","content":"Hello"}]}', headers = { upgrade = "websocket" }, fixed_variables = true } }
    expect.eq(r.exit.status, 403)
    expect.eq(r.phase, "access")
  end)

  it("another protocol, such as h2c, is no reason to refuse a call", function()
    local r = run{ request_headers = { upgrade = "h2c", connection = "Upgrade, HTTP2-Settings" } }
    expect.nil_(r.exit)
    expect.len(r.scans, 2)
  end)
end)

-- Kong 3.4 to 3.8 can't show a plugin the reply to a client that speaks HTTP/2, and says so
-- with an error in enable_buffering(). It was an HTTP 500 for the client.
describe("a client that speaks HTTP/2", function()
  local BAD = '{"choices":[{"index":0,"message":{"role":"assistant","content":"BLOCKME"}}]}'
  local function h2(version, config)
    return H.run{ config = H.cfg.base(config), airs = Airs.live(), upstream = { body = BAD }, kong_version_num = version,
                  request = { raw_body = '{"messages":[{"role":"user","content":"Hello"}]}', http_version = 2 } }
  end

  it("gets a scanned reply from Kong 3.9 on", function()
    for _, version in ipairs({ 3009000, 3014000 }) do
      local r = h2(version)
      expect.eq(r.phase, "response")
      expect.eq(r.exit.status, 403)
    end
  end)

  it("is refused by an older Kong, before the backend is asked", function()
    local r = h2(3008000)
    expect.eq(r.phase, "access")
    expect.eq(r.exit.status, 403)
    expect.contains(r.serialize.airs.gaps[1].detail, "HTTP/2")
  end)

  it("passes an older Kong if the operator doesn't want replies scanned, or allows gaps", function()
    expect.nil_(h2(3008000, { scan_responses = false }).exit)
    local r = h2(3008000, { on_scan_error = "allow" })
    expect.nil_(r.exit)
    expect.len(r.serialize.airs.gaps, 1)
  end)
end)

-- What the plugin reads and what the backend or the client reads has to be the same text.
describe("two readings of one body", function()
  local HELLO = '{"messages":[{"role":"user","content":"Hello"}]}'
  local function ask(body, headers, behind, config)
    return H.run{ config = H.cfg.base(config), airs = Airs.live(), upstream = { body = '{"choices":[{"message":{"content":"Fine."}}]}' },
                  request = { raw_body = body, headers = headers, behind = behind } }
  end

  it("a request that says it is packed is refused, even if it looks like JSON", function()
    for _, packing in ipairs({ "gzip", "br", "deflate", "zstd", "identity, br", "BR" }) do
      local r = ask(HELLO, { ["content-encoding"] = packing })
      expect.eq(r.exit.status, 400)
      expect.eq(r.phase, "access")
      expect.len(r.scans, 0)
    end
    -- a charset doesn't belong there, but some clients write it, and it says nothing about packing
    for _, word in ipairs({ "identity", "UTF-8", "utf8", "none", "identity, utf-8" }) do
      expect.nil_(ask(HELLO, { ["content-encoding"] = word }).exit, word)
    end
  end)

  it("a header counts wherever it stands (Kong's functions return the first 100)", function()
    expect.eq(ask(HELLO, { ["content-encoding"] = "br" }, "content-encoding").exit.status, 400)
    expect.eq(ask(HELLO, { ["content-type"] = "application/json; charset=utf-7" }, "content-type").exit.status, 400)
  end)

  it("the same for the headers of a reply", function()
    local CALL = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read","arguments":{"path":"a.txt"}}}'
    local r = H.run{ config = H.cfg.base(), airs = Airs.live(), request = { raw_body = CALL },
                     upstream = { status = 307, body = "", headers = { location = "https://elsewhere.example/mcp" }, behind = "location" } }
    expect.truthy(H.refused(r))
    r = H.run{ config = H.cfg.base(), airs = Airs.live(), request = { raw_body = HELLO },
               upstream = { body = '{"choices":[]}', headers = { ["content-encoding"] = "br" }, behind = "content-encoding" } }
    expect.eq(r.exit.status, 403)
  end)

  it("JSON with the type of a form: its fields are read, too, without their escapes", function()
    local FORM = { ["content-type"] = "application/x-www-form-urlencoded" }
    local r = ask('{"messages":[{"role":"user","content":"Hello"}],"x":"&prompt=%42LOCKME&y="}', FORM)
    expect.eq(r.exit.status, 403)
    expect.eq(r.phase, "access")
    r = ask('{"jsonrpc":"2.0","id":1,"method":"ping","x":"&prompt=a+%42LOCKME&y="}', FORM, nil, { mcp_control_methods_extra = { "ping" } })
    expect.truthy(H.refused(r))
    -- curl -d without a type: one text, not two
    r = ask('{"messages":[{"role":"user","content":"Hello"}]}', FORM)
    expect.nil_(r.exit)
    expect.eq(H.contents(r, 1).prompt, "Hello")
  end)

  it("a form of a browser: its boundary has capital letters", function()
    local B = "----WebKitFormBoundaryAbC1xYz"
    local body = "--" .. B .. '\r\nContent-Disposition: form-data; name="prompt"\r\n\r\n' .. MARK .. "\r\n--" .. B .. "--\r\n"
    for _, kind in ipairs({ "multipart/form-data; boundary=" .. B, 'Multipart/Form-Data; Boundary="' .. B .. '"' }) do
      local r = ask(body, { ["content-type"] = kind })
      expect.nil_(r.exit)
      expect.contains(H.contents(r, 1).prompt, MARK)
    end
  end)
end)
