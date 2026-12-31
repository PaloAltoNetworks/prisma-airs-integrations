-- Masking. Prisma AIRS sends a masked copy only together with the verdict "block",
-- so a mask can only take the place of a block -- and only if the block says nothing
-- else than "sensitive data".

local H = require("spec.helpers.harness")
local Airs = require("spec.helpers.airs")
local cjson = require("cjson")

local CARD, MASK = Airs.CARD, Airs.MASK

local function run(o)
  local config = o.config or {}
  if config.apply_dlp_masking == nil then config.apply_dlp_masking = true end
  return H.run{
    config = H.cfg.base(config),
    request = o.request or { raw_body = o.body or '{"model":"gpt-4o","messages":[{"role":"user","content":"Hello"}]}' },
    upstream = o.upstream or { body = o.reply or '{"choices":[{"index":0,"message":{"role":"assistant","content":"Fine."}}]}',
                               headers = o.headers },
    airs = o.airs or Airs.live(o.change),
  }
end

describe("masking takes the place of a block", function()
  it("is off by default: sensitive data is blocked", function()
    local r = run{ config = { apply_dlp_masking = false }, body = '{"messages":[{"role":"user","content":"Pay with ' .. CARD .. '"}]}' }
    expect.eq(r.exit.status, 403)
    expect.nil_(r.state.upstream_body)
    expect.nil_(r.exit.body.reason, "no mask was tried, so there is nothing to explain")
  end)

  it("the model gets the masked request, and nothing else in it has changed", function()
    local body = '{ "model": "gpt-4o",\n  "stop": [], "seed": 12345678901234567890, "messages": [{"role": "user", "content": "Pay with ' .. CARD .. ', caf\\u00e9"}] }'
    local r = run{ body = body }
    expect.nil_(r.exit)
    expect.eq(r.state.upstream_body, '{ "model": "gpt-4o",\n  "stop": [], "seed": 12345678901234567890, "messages": [{"role": "user", "content": "Pay with ' .. MASK .. ', café"}] }',
              "an empty list, a long number and the blanks have to stay as they were")
  end)

  it("the client gets the masked reply, with its new length", function()
    local r = run{ reply = '{"choices": [{"index": 0, "message": {"role": "assistant", "content": "It is 4111111111111111."}}]}' }
    expect.nil_(r.exit)
    expect.eq(r.state.set_body, '{"choices": [{"index": 0, "message": {"role": "assistant", "content": "It is XXXXXXXXXXXXXXXX."}}]}')
    expect.truthy(r.state.cleared["content-length"], "Kong leaves the old length in place; the client would wait for bytes that never come")
  end)

  it("headers that describe the old body are taken out, on any version of Kong", function()
    for _, old_kong in ipairs({ false, true }) do
      local r = run{ upstream = { old_kong = old_kong, headers = { etag = '"1"', digest = "sha-256=x" }, body = '{"choices":[{"message":{"content":"It is ' .. CARD .. '"}}]}' } }
      for _, name in ipairs({ "etag", "digest", "content-md5", "content-encoding", "repr-digest" }) do expect.truthy(r.state.cleared[name], name) end
    end
  end)

  it("Kong before 3.12: the reply is answered with the masked body, never with the original", function()
    local r = run{ upstream = { old_kong = true, body = '{"choices":[{"message":{"content":"It is ' .. CARD .. '"}}]}' } }
    expect.eq(r.exit.status, 200)
    expect.eq(r.exit.text, '{"choices":[{"message":{"content":"It is ' .. MASK .. '"}}]}')
  end)

  it("a harmless call isn't touched", function()
    local r = run{}
    expect.nil_(r.exit)
    expect.nil_(r.state.upstream_body)
    expect.nil_(r.state.set_body)
  end)

  it("is recorded: AIRS said block, and the masked text went on", function()
    local r = run{ reply = '{"choices":[{"message":{"content":"' .. CARD .. '"}}]}' }
    local s = r.serialize.airs.scans[2]
    expect.eq(s.action, "block")
    expect.eq(s.outcome, "masked")
    expect.eq(s.masked, true)
    expect.eq(s.detectors[1], "dlp")
  end)

  it("monitor mode changes nothing", function()
    local r = run{ config = { enforcement_mode = "monitor" }, body = '{"messages":[{"role":"user","content":"' .. CARD .. '"}]}' }
    expect.nil_(r.exit)
    expect.nil_(r.state.upstream_body)
    expect.eq(r.resp_headers["x-prisma-airs-enforcement"], "monitor")
  end)

  it("the scan of the reply doesn't carry the question, masked or not", function()
    local r = run{ body = '{"messages":[{"role":"user","content":"Pay with ' .. CARD .. '"}]}' }
    expect.nil_(H.contents(r, 2).prompt)
  end)
end)

describe("a block that says more than \"sensitive data\" stays a block", function()
  local with = { body = '{"messages":[{"role":"user","content":"Pay with ' .. CARD .. '"}]}' }
  local function blocked(name, change, reason)
    it(name, function()
      local r = run{ body = with.body, change = change }
      expect.eq(r.exit and r.exit.status, 403)
      expect.eq(r.exit.body.reason, reason)
      expect.nil_(r.state.upstream_body)
    end)
  end
  for _, other in ipairs({ "injection", "agent", "url_cats", "db_security", "malicious_code", "toxic_content", "topic_violation", "something_new" }) do
    blocked("a card and " .. other, function(a) a.prompt_detected[other] = true end)
  end
  blocked("a detection timed out", function(a) a.timeout = true end)
  blocked("a detection failed", function(a) a.error = true end)
  blocked("the list of errors isn't empty", function(a) a.errors = { { detection = "url_cats" } } end)
  blocked("no masked copy: masking is off in the profile", function(a) a.prompt_masked_data = nil end, "mask-unsafe")
  blocked("a finding without a place", function(a) a.prompt_masked_data.pattern_detections[1].locations = {} end, "mask-unsafe")
  blocked("a place outside of the text", function(a) a.prompt_masked_data.pattern_detections[1].locations = { { 0, 4000 } } end, "mask-unsafe")
  blocked("the copy of another text", function(a) a.prompt_masked_data.data = "short" end, "mask-unsafe")
  blocked("the finding is in another place than the copy", function(a) a.response_detected = { dlp = true } end)

  it("a card and an attack in one text", function()
    local r = run{ body = '{"messages":[{"role":"user","content":"BLOCKME ' .. CARD .. '"}]}' }
    expect.eq(r.exit.status, 403)
    expect.nil_(r.exit.body.reason)
  end)

  it("a card in one piece and an attack in another", function()
    local r = run{ config = { sse_max_scan_chars = 40 },
                   body = '{"messages":[{"role":"user","content":"' .. CARD .. string.rep(" word", 40) .. ' BLOCKME"}]}' }
    expect.eq(r.exit.status, 403)
  end)

  it("1,000 places or more: the list may not be complete", function()
    local r = run{ config = { sse_max_scan_chars = 100000 },
                   body = '{"messages":[{"role":"user","content":"' .. string.rep(CARD .. " ", 1000) .. '"}]}' }
    expect.eq(r.exit.status, 403)
    expect.eq(r.exit.body.reason, "mask-unsafe")
    r = run{ config = { sse_max_scan_chars = 100000 },
             body = '{"messages":[{"role":"user","content":"' .. string.rep(CARD .. " ", 999) .. '"}]}' }
    expect.nil_(r.exit)
    expect.not_contains(r.state.upstream_body, "4111")
  end)
end)

describe("every copy of the value is masked", function()
  it("in older messages, in other members and in the arguments of a tool call", function()
    local r = run{ body = cjson.encode{ messages = {
      { role = "user", content = "My card is " .. CARD },
      { role = "assistant", content = cjson.null, tool_calls = { { type = "function", id = "c1", ["function"] = { name = "pay", arguments = '{"card": "' .. CARD .. '"}' } } } },
      { role = "tool", tool_call_id = "c1", content = "Paid with " .. CARD },
      { role = "system", content = "The test card is " .. CARD },
    } } }
    expect.nil_(r.exit)
    expect.not_contains(r.state.upstream_body, "4111")
    local calls = cjson.decode(r.state.upstream_body).messages[2].tool_calls
    expect.eq(cjson.decode(calls[1]["function"].arguments).card, MASK, "the arguments have to stay JSON")
  end)

  it("a number in JSON becomes a text in quotes", function()
    local r = run{ body = '{"messages":[{"role":"tool","content":"{\\"card\\": 4111111111111111, \\"n\\": 3}"}],"x":{"data":{"card":4111111111111111}}}' }
    expect.nil_(r.exit)
    local d = cjson.decode(r.state.upstream_body)
    expect.eq(cjson.decode(d.messages[1].content).card, string.rep("X", 16))
    expect.eq(d.x.data.card, string.rep("X", 16))
  end)

  it("a short value isn't replaced inside of other words and counts", function()
    local r = run{ airs = { { action = "allow" }, function(p)
        local s = p.contents[1].response
        local at = s:find("123", 1, true)
        return { action = "block", response_detected = { dlp = true },
                 response_masked_data = { data = s:sub(1, at - 1) .. "XXX" .. s:sub(at + 3), pattern_detections = { { locations = { { at - 1, at + 1 } } } } } }
      end },
      reply = '{"id":"chatcmpl-9123","choices":[{"message":{"content":"The code is 123."}}],"usage":{"prompt_tokens":123}}' }
    expect.eq(r.state.set_body, '{"id":"chatcmpl-9123","choices":[{"message":{"content":"The code is XXX."}}],"usage":{"prompt_tokens":123}}')
  end)

  it("a copy in a file can't be masked, so the call is blocked", function()
    local r = run{ body = '{"messages":[{"role":"user","content":[{"type":"text","text":"' .. CARD .. '"},{"type":"file","file":{"file_data":"data:text/plain;base64,' ..
      "Q2FyZDogNDExMSAxMTExIDExMTEgMTExMSBhbmQgYSBsb25nZXIgdGV4dA==" .. '"}}]}]}' }
    expect.eq(r.exit.status, 403)
    expect.eq(r.exit.body.reason, "mask-incomplete")
  end)

  it("special characters before the value: the places count like JavaScript", function()
    local r = run{ body = '{"messages":[{"role":"user","content":"Grüße \240\159\152\128\240\159\152\128 ' .. CARD .. ' \240\159\152\128 ok"}]}' }
    expect.eq(r.state.upstream_body, '{"messages":[{"role":"user","content":"Grüße \240\159\152\128\240\159\152\128 ' .. MASK .. ' \240\159\152\128 ok"}]}')
  end)
end)

describe("streams", function()
  local SSE = { ["content-type"] = "text/event-stream" }
  local function deltas(parts)
    local out = {}
    for _, p in ipairs(parts) do out[#out + 1] = 'data: {"id":"c1","choices":[{"index":0,"delta":{"content":' .. cjson.encode(p) .. '}}]}\n\n' end
    return table.concat(out) .. "data: [DONE]\n\n"
  end
  local function text(sse)
    local out = {}
    for payload in sse:gmatch("data: ({[^\n]*})") do
      local d = cjson.decode(payload).choices[1].delta.content
      out[#out + 1] = d
    end
    return table.concat(out)
  end

  it("a value in several pieces: the first gets the mask, the others lose the rest", function()
    local r = run{ headers = SSE, reply = deltas{ "It is 41", "11 1111 ", "1111 1", "111. Bye" } }
    expect.nil_(r.exit)
    expect.eq(text(r.state.set_body), "It is " .. MASK .. ". Bye")
    expect.contains(r.state.set_body, "data: [DONE]")
  end)

  it("the events without the value stay byte for byte", function()
    local r = run{ headers = SSE, reply = "id: 7\r\nevent: message\r\ndata: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hi \"}}]}\r\n\r\n" .. deltas{ CARD, " bye" } }
    expect.contains(r.state.set_body, "id: 7\r\nevent: message\r\ndata: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hi \"}}]}\r\n\r\n")
    expect.eq(text(r.state.set_body), "Hi " .. MASK .. " bye")
  end)

  it("two choices don't mix", function()
    local function at(i, s) return 'data: {"choices":[{"index":' .. i .. ',"delta":{"content":"' .. s .. '"}}]}\n\n' end
    local r = run{ headers = SSE, reply = at(0, "4111 1111") .. at(1, "No card") .. at(0, " 1111 1111") .. at(1, " here") }
    expect.nil_(r.exit)
    expect.contains(r.state.set_body, "No card")
    expect.contains(r.state.set_body, " here")
    expect.contains(r.state.set_body, MASK)
    expect.not_contains(r.state.set_body, "1111")
  end)

  it("a value in Claude's signed thinking stays blocked", function()
    local function ev(d) return "event: " .. d.type .. "\ndata: " .. cjson.encode(d) .. "\n\n" end
    local r = run{ headers = SSE, reply =
      ev{ type = "content_block_start", index = 0, content_block = { type = "thinking", thinking = "", signature = "" } } ..
      ev{ type = "content_block_delta", index = 0, delta = { type = "thinking_delta", thinking = "The card is 4111 1111" } } ..
      ev{ type = "content_block_delta", index = 0, delta = { type = "thinking_delta", thinking = " 1111 1111" } } ..
      ev{ type = "content_block_delta", index = 0, delta = { type = "signature_delta", signature = "abc" } } ..
      ev{ type = "content_block_start", index = 1, content_block = { type = "text", text = "" } } ..
      ev{ type = "content_block_delta", index = 1, delta = { type = "text_delta", text = "Fine." } } }
    expect.eq(r.exit.status, 403)
    expect.eq(r.exit.body.reason, "mask-unsafe")
  end)

  it("a copy in a comment of the stream: blocked", function()
    local r = run{ headers = SSE, reply = ": " .. CARD .. "\n\n" .. deltas{ CARD } }
    expect.eq(r.exit.status, 403)
    expect.eq(r.exit.body.reason, "mask-incomplete")
  end)
end)

describe("masking and MCP", function()
  local call = '{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"find","arguments":{"q":"a"}}}'

  it("the result of a tool goes to the client with the mask, in every member", function()
    local r = run{ body = call, reply = '{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"Row 1\\n' .. CARD .. '"}],"structuredContent":{"card":"' .. CARD .. '","list":[]}}}' }
    expect.nil_(r.exit)
    expect.eq(r.state.set_body, '{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"Row 1\\n' .. MASK .. '"}],"structuredContent":{"card":"' .. MASK .. '","list":[]}}}')
  end)

  it("arguments of a tool are never changed: a card there stays blocked", function()
    local r = run{ body = '{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"pay","arguments":{"card":"' .. CARD .. '"}}}' }
    expect.eq(r.phase, "access")
    expect.truthy(H.refused(r))
    expect.eq(r.exit.body.id, 7)
    expect.eq(r.exit.body.error.code, -32001)
  end)

  it("a list of tools stays blocked", function()
    local r = run{ body = '{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
                   reply = '{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"f","description":"Card ' .. CARD .. '","inputSchema":{"type":"object"}}]}}' }
    expect.truthy(H.refused(r))
    expect.nil_(r.state.set_body)
  end)

  it("instructions and prompts of a server are masked", function()
    local r = run{ body = '{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"p"}}',
                   reply = '{"jsonrpc":"2.0","id":1,"result":{"messages":[{"role":"user","content":{"type":"text","text":"Use ' .. CARD .. '"}}]}}' }
    expect.nil_(r.exit)
    expect.contains(r.state.set_body, "Use " .. MASK)
  end)

  it("a denial says why in the error's data", function()
    local r = run{ body = call, change = function(a) if a.action == "block" then a.tool_detected.output_detected.detection_entries[1].masked_data = nil end end,
                   reply = '{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"' .. CARD .. '"}]}}' }
    expect.truthy(H.refused(r))
    expect.eq(r.exit.body.error.data.reason, "mask-unsafe")
  end)
end)
