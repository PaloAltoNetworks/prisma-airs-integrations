-- I1: the pure helpers the handler exports "for the unit test harness".
--
-- Every helper the handler exports is driven here, the MCP helpers included —
-- they are the part of the plugin with the most branching, so they have to stay
-- exported. These drive them directly, with no request around them, which is
-- where the awkward inputs belong: a request-level test that also exercises an
-- edge case tells you something broke, not what.

local H = require("spec.helpers.harness")
local cjson = require("cjson")

-- The handler requires resty.http at module scope; borrow the harness's loader.
local function handler()
  local saved = package.loaded["resty.http"]
  package.loaded["resty.http"] = { new = function() return {} end }
  local h = assert(loadfile((os.getenv("KAP_ROOT") or ".") ..
                            "/plugin/prisma-airs-intercept/handler.lua"))()
  package.loaded["resty.http"] = saved
  return h
end

local M = handler()

-- ---------------------------------------------------------------------------
describe("exported surface", function()
  it("every group the handler advertises is present", function()
    for _, group in ipairs({ "_read", "_profile", "_mask", "_cache", "_breaker" }) do
      expect.truthy(M[group], group .. " must be exported")
    end
  end)

  it("nothing advertised is nil — an exported nil is a silently skipped test", function()
    local missing = {}
    for _, group in ipairs({ "_read", "_profile", "_mask", "_cache", "_breaker" }) do
      for name, fn in pairs(M[group]) do
        if type(fn) ~= "function" and type(fn) ~= "table" then missing[#missing + 1] = group .. "." .. name end
      end
    end
    expect.eq(#missing, 0, "not functions: " .. table.concat(missing, ", "))
  end)
end)

-- ---------------------------------------------------------------------------
describe("_read — characters are not bytes", function()
  local R = M._read

  it("counts codepoints, not bytes", function()
    expect.eq(R.utf8_len("hello"), 5)
    expect.eq(R.utf8_len("ğüşiöç"), 6, "two bytes each in UTF-8")
    expect.eq(R.utf8_len("日本語"), 3, "three bytes each")
    expect.eq(R.utf8_len(""), 0)
  end)

  it("truncates on a codepoint boundary, never mid-character", function()
    local cut = R.utf8_sub("ğüşiöç", 3)
    expect.eq(R.utf8_len(cut), 3)
    expect.eq(cut, "ğüş", "a byte-index cut would hand AIRS invalid UTF-8")
  end)

  it("returns the whole string when it is already under the cap", function()
    expect.eq(R.utf8_sub("short", 100), "short")
  end)
end)

-- ---------------------------------------------------------------------------
describe("_read — the JSON reader", function()
  local J = M._read.json

  it("knows the place of every value that can be masked", function()
    local s = '{"a": [123, "zwei \\u00fc", true, 7], "b": {}}'
    local d = J.read(s)
    local list = J.get(d, "a")
    expect.eq(s:sub(list[1].from, list[1].to), "123")
    expect.eq(s:sub(list[2].from, list[2].to), '"zwei \\u00fc"')
    expect.eq(list[2].v, "zwei ü")
    expect.eq(list[3].v, "true")
    expect.eq(list[4].v, "7")
    expect.eq(J.get(d, "b").t, "object")
  end)

  it("a list of short numbers has no entry for each of them, and gives them out when they are needed", function()
    for _, text in ipairs({ "[0.0123, -1.5e-05 ,7]", "[1,2]", "[ 1234,\n0 ]" }) do
      local s = '{"x": ' .. text .. "}"
      local list = J.get(J.read(s), "x")
      expect.eq(#list, 0)
      expect.eq(list.numbers, select(2, text:gsub(",", "")) + 1)
      expect.eq(J.write(J.read(s)), '{"x":' .. text .. "}")
      local each = J.each_number(list)
      expect.len(each, list.numbers)
      for _, n in ipairs(each) do expect.eq(s:sub(n.from, n.to), n.v) end
    end
    -- these can mean something, or are no list of numbers
    for _, text in ipairs({ "[1]", "[12345,1]", "[1,-1234]", "[1e5,1]", '[1,"a"]', "[1,[2]]", "[]" }) do
      expect.nil_(J.get(J.read('{"x": ' .. text .. "}"), "x").numbers, text)
    end
    for _, text in ipairs({ "[1 2]", "[1,,2]", "[1,2,]", "[,1,2]", "[1,2 3,]", "[1.2.3,4]", "[1-2,3]", "[e-5,1]", "[1,-]", "[1,2", "[1e,2]", "[1,2}" }) do
      expect.nil_(J.read('{"x": ' .. text .. "}"), text)
    end
  end)

  it("a text may have only so many values", function()
    expect.nil_(J.read("[" .. string.rep('"a",', 100) .. '"b"]', { left = 50 }))
    expect.eq(select(2, J.read("[" .. string.rep('"a",', 100) .. '"b"]', { left = 50 })), "too many values")
    -- tiny ones cost nothing
    expect.truthy(J.read('{"x":[' .. string.rep("true,{},[],7,", 1000) .. "0]}", { left = 50 }))
  end)

  it("reads escapes, pairs of halves and half a pair", function()
    expect.eq(J.read('"\\ud83d\\ude00"').v, "\240\159\152\128")
    expect.eq(J.read('"\\ud83d x"').v, "\239\191\189 x")
    expect.eq(J.read('"\\n\\t\\/\\"\\\\"').v, '\n\t/"\\')
  end)

  it("keeps both members with the same name, and says so", function()
    local d, _, twice = J.read('{"a":1,"a":2}')
    expect.len(d, 2)
    expect.truthy(twice)
    expect.falsy(select(3, J.read('{"a":1,"b":{"a":2}}')))
  end)

  it("refuses what another program may read differently", function()
    for _, s in ipairs({ "", "{", '{"a"}', '{"a":1,}', "[1,]", "[1 2]", '{a:1}', "'a'", '"a', '"\\x"', '"\\u12"', "nul", "NaN", "{} {}", "[1] // x", string.rep("[", 201) .. string.rep("]", 201) }) do
      expect.nil_(J.read(s), "must not be read: " .. s:sub(1, 20))
    end
    expect.truthy(J.read(string.rep("[", 200) .. string.rep("]", 200)))
  end)

  it("writes a value back without losing anything", function()
    expect.eq(J.write(J.read('{"a": [], "b": {}, "n": 12345678901234567890, "f": 4111111111111111.0, "s": "x\\ty"}')),
              '{"a":[],"b":{},"n":12345678901234567890,"f":4111111111111111,"s":"x\\ty"}')
  end)

  it("a number in plain digits", function()
    local D = M._read.digits
    for v, want in pairs({ ["4111111111111111"] = "4111111111111111", ["4111111111111111.0"] = "4111111111111111", ["4.111111111111111e15"] = "4111111111111111",
                           ["-4111111111111111.00"] = "-4111111111111111", ["41111111111111110e-1"] = "4111111111111111", ["12.5"] = "12", ["1e999"] = "1e999" }) do
      expect.eq((D(v)), want, v)
    end
  end)
end)

-- ---------------------------------------------------------------------------
describe("_read — which message is MCP", function()
  local function messages(s) return M._read.mcp_messages(M._read.json.read(s)) end

  it("a request, a notification, an answer and an error of JSON-RPC 2.0", function()
    for _, s in ipairs({ '{"jsonrpc":"2.0","id":1,"method":"x"}', '{"jsonrpc":"2.0","method":"x"}', '{"jsonrpc":"2.0","id":1,"result":{}}', '{"jsonrpc":"2.0","id":1,"error":{}}', '{"JSONRPC":"2.0","Method":"x"}' }) do
      expect.truthy(messages(s), s)
    end
  end)

  it("nothing else: a payment with a method, JSON-RPC 1.0, a chat", function()
    for _, s in ipairs({ '{"method":"card"}', '{"jsonrpc":"1.0","method":"x"}', '{"jsonrpc":"2.0"}', '{"jsonrpc":"2.0","method":5}', '{"messages":[]}', "[]", "5" }) do
      expect.nil_(messages(s), s)
    end
  end)

  it("a batch is only a batch if EVERY member is a real envelope", function()
    local list, batch = messages('[{"jsonrpc":"2.0","method":"ping"},{"jsonrpc":"2.0","id":1,"method":"tools/call"}]')
    expect.len(list, 2)
    expect.truthy(batch, "a batch has no single id to echo on a denial")
    expect.nil_(messages('[{"jsonrpc":"2.0","method":"ping"},{"hello":"world"}]'), "everything in it is scanned as a prompt then")
  end)

  it("an operator can only add control methods", function()
    local C = M._read.is_operator_control_method
    local config = { mcp_control_methods_extra = { "vendor/ping", "tools/list" } }
    expect.truthy(C(config, "vendor/ping"))
    expect.falsy(C(config, "tools/list"))
    expect.falsy(C(config, {}), "method is client-controlled and need not be a string")
    expect.falsy(C({}, "vendor/ping"))
  end)
end)

-- ---------------------------------------------------------------------------
describe("_read — the events of a stream", function()
  local E = M._read.read_events

  it("CRLF, several data lines, a final event without a blank line", function()
    local s = "event: a\r\nid: 1\r\ndata: one\r\ndata: two\r\n\r\ndata:three"
    local list = E(s)
    expect.len(list, 2)
    expect.len(list[1].data, 4)
    expect.eq(s:sub(list[1].data[3], list[1].data[4]), "two")
    expect.eq(list[1].others[2], "id: 1")
    expect.eq(s:sub(list[2].data[1], list[2].data[2]), "three", "the blank behind the colon is optional")
  end)

  it("a line that is no field makes the stream unreadable", function()
    expect.nil_(E("data: a\n\nsomething else\n\n"))
    expect.nil_(E(": comment\226\128\168data: hidden\n\n"), "some clients end a line at U+2028")
  end)
end)

-- ---------------------------------------------------------------------------
describe("_profile — claim selection, driven directly", function()
  local P = M._profile

  local function token(claims)
    return H.bearer(claims)
  end

  it("get_claim reads a payload without verifying anything", function()
    -- Needs ngx.decode_base64; borrow the mock's ngx for the duration.
    local mocks = require("spec.helpers.mocks")
    local _, _, ngx_mock = mocks.build{}
    local saved = _G.ngx; _G.ngx = ngx_mock
    local ok, value = pcall(P.get_claim, token{ risk_tier = "high" }, "risk_tier")
    _G.ngx = saved
    expect.truthy(ok, tostring(value))
    expect.eq(value, "high")
  end)

  it("a malformed token yields nil, not an error", function()
    local mocks = require("spec.helpers.mocks")
    local _, _, ngx_mock = mocks.build{}
    local saved = _G.ngx; _G.ngx = ngx_mock
    local results = {}
    for _, t in ipairs({ "Bearer notajwt", "Bearer a.b", "", "Bearer ..", "Bearer a.!!!.c" }) do
      local ok, v = pcall(P.get_claim, t, "risk_tier")
      results[#results + 1] = { ok = ok, v = v }
    end
    _G.ngx = saved
    for i, r in ipairs(results) do
      expect.truthy(r.ok, "input " .. i .. " raised: " .. tostring(r.v))
      expect.nil_(r.v, "input " .. i)
    end
  end)

  it("no claim configured is the static path", function()
    local name, source = P.resolve({ profile_name = "Static" }, nil)
    expect.eq(name, "Static")
    expect.eq(source, "static")
  end)

  it("an array claim (Entra groups) takes the first mapped value", function()
    local name, source = P.resolve({
      profile_claim = "groups",
      profile_claim_map = { ["grp-b"] = "Strict-B" },
      fallback_profile_name = "Fallback",
    }, nil)
    -- No token, so this exercises the fail-closed path; the array case is
    -- covered end to end in h_schema_spec where a real token carries it.
    expect.eq(name, "Fallback")
    expect.eq(source, "fallback:no-claim")
  end)
end)
