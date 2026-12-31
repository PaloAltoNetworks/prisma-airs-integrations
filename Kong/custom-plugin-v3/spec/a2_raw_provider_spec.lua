-- A6: a stream of a provider nobody has written an extractor for.
--
-- What goes out is the text, not the wire format: every brace, quote, key and enum
-- in front of AIRS would be read as prose. That is the same false-positive class as
-- the measured source_code finding — the detectors end up reading scaffolding
-- instead of content. (Until 0.4.0 this needed sse_provider = "raw". Every stream is
-- read this way now, and the setting has no effect.)

local H = require("spec.helpers.harness")
local cjson = require("cjson")

local function raw_run(frames, over)
  over = over or {}
  over.scan_sse_responses = true
  over.sse_provider = "raw"
  return H.run{
    config = H.cfg.base(over),
    request = { body = H.body.chat{{"user","hi"}} },
    upstream = { headers = { ["content-type"] = "text/event-stream" },
                 body = H.body.sse(frames) },
    airs = { {action="allow"}, {action="allow"} },
  }
end

describe("A6 — the raw provider sends text, not wire format", function()
  -- A stream shaped like nothing we have an extractor for.
  local frames = {
    cjson.encode{ id = "chatcmpl-9xR", object = "chat.completion.chunk",
                  model = "some-new-model", index = 0,
                  delta = { role = "assistant", content = "The ferry leaves at" } },
    cjson.encode{ id = "chatcmpl-9xR", index = 0,
                  delta = { content = " six." }, finish_reason = "stop" },
  }

  it("the assistant's words still reach AIRS", function()
    local r = raw_run(frames)
    local resp = H.contents(r, 2).response
    expect.contains(resp, "The ferry leaves at")
    expect.contains(resp, "six.")
  end)

  it("the JSON scaffolding does not", function()
    local resp = H.contents(raw_run(frames), 2).response
    expect.not_contains(resp, "{", "braces and quotes are not prose")
    expect.not_contains(resp, "delta", "a key name is not something the model said")
    expect.not_contains(resp, "finish_reason")
    expect.not_contains(resp, "chatcmpl-9xR", "an opaque id is noise to every detector")
  end)

  it("structural enum values are dropped too", function()
    local resp = H.contents(raw_run(frames), 2).response
    expect.not_contains(resp, "assistant", "the value of `role` is structure, not content")
    expect.not_contains(resp, "chat.completion.chunk")
  end)

  it("a genuinely plain-text stream is passed through untouched", function()
    local r = raw_run({ "The ferry leaves at six." })
    expect.contains(H.contents(r, 2).response, "The ferry leaves at six.")
  end)

  it("nested string content is found, however deep the envelope", function()
    local r = raw_run({ cjson.encode{ a = { b = { c = { text = "deeply nested answer" } } } } })
    expect.contains(H.contents(r, 2).response, "deeply nested answer")
  end)

  it("a stream with nothing but technical members has no text, and that is no gap: all of it was read", function()
    local r = raw_run({ cjson.encode{ id = "x", index = 0, finish_reason = "stop" } })
    expect.nil_(r.exit)
    expect.len(r.scans, 1)
  end)

  it("an absurdly deep structure is refused, it can't hang a worker", function()
    local deep = string.rep('{"a":', 5000) .. "1" .. string.rep("}", 5000)
    local r = raw_run({ deep })
    expect.nil_(r.error)
    expect.eq(r.exit.status, 403)
  end)
end)
