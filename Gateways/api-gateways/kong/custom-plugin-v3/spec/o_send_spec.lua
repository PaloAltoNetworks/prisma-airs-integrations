-- How a long text goes out, and what happens when Prisma AIRS is busy.

local H = require("spec.helpers.harness")
local Airs = require("spec.helpers.airs")
local M = H.pure("v2")

local function words(n) local out = {}; for i = 1, n do out[i] = string.format("word%05d", i) end; return table.concat(out, " ") end
local function chat(s) return { raw_body = '{"messages":[{"role":"user","content":"' .. s .. '"}]}' } end
local FINE = { body = '{"choices":[{"message":{"content":"Fine."}}]}' }

describe("pieces of a long text", function()
  local pieces = M._read.pieces

  it("every word is whole in one of them, and none is longer than the limit", function()
    local text = words(3000)
    local list = pieces({ text }, 1000)
    local all = table.concat(list, "|")
    for i = 1, 3000 do expect.truthy(all:find(string.format("word%05d", i), 1, true)) end
    for _, s in ipairs(list) do expect.truthy(#s <= 1000) end
  end)

  it("the end of a piece is the beginning of the next", function()
    local list = pieces({ words(500) }, 1000)
    local last = list[1]:match("(word%d+)%s*$")
    expect.contains(list[2], last)
  end)

  it("counts characters, not bytes, and never cuts one in two", function()
    local list = pieces({ string.rep("ğ", 2500) }, 1000)
    for _, s in ipairs(list) do
      expect.truthy(M._read.text.is_utf8(s))
      expect.truthy(M._read.utf8_len(s) <= 1000)
    end
    expect.truthy(M._read.utf8_len(list[1]) > 500, "a byte counter would cut at half")
  end)

  it("comes to an end with the smallest limits", function()
    for size = 1, 9 do expect.truthy(#pieces({ words(20), "", "   ", "x" }, size) > 0) end
  end)

  it("a text of blanks isn't sent", function() expect.len(pieces({ "   \n  " }, 100), 0) end)
end)

describe("a text in several scans", function()
  it("the newest piece goes out first, and one record says how many there were", function()
    local r = H.run{ config = H.cfg.base{ sse_max_scan_chars = 1000 }, request = chat(words(500)), upstream = FINE, airs = Airs.live() }
    expect.truthy(#r.scans > 5)
    expect.contains(H.contents(r, 1).prompt, "word00500")
    expect.eq(r.serialize.airs.scans[1].scans, #r.scans - 1)
    expect.len(r.serialize.airs.scans, 2)
  end)

  it("a finding in any of them blocks the call", function()
    for _, at in ipairs({ 1, 250, 500 }) do
      local list = {}
      for w in words(500):gmatch("%S+") do list[#list + 1] = w end
      list[at] = "BLOCKME"
      local r = H.run{ config = H.cfg.base{ sse_max_scan_chars = 1000 }, request = chat(table.concat(list, " ")), upstream = FINE, airs = Airs.live() }
      expect.eq(r.exit.status, 403)
      expect.eq(r.phase, "access")
    end
  end)

  it("more than 400 scans are a gap, unless the operator has chosen otherwise", function()
    local long = words(9000)
    local r = H.run{ config = H.cfg.base{ sse_max_scan_chars = 200 }, request = chat(long), upstream = FINE, airs = Airs.live() }
    expect.eq(r.exit.status, 413)
    expect.len(r.scans, 0)
    r = H.run{ config = H.cfg.base{ sse_max_scan_chars = 200, sse_truncation_fail_closed = false }, request = chat(long), upstream = FINE, airs = Airs.live() }
    expect.nil_(r.exit)
    expect.eq(r.serialize.airs.scans[1].scans, 400)
    expect.eq(r.serialize.airs.gaps[1].kind, "truncated")
  end)
end)

describe("a busy tenant and hiccups", function()
  local function busy(n)          -- the first n answers are HTTP 429
    local count = 0
    return setmetatable({}, { __index = function()
      return function(p) count = count + 1; if count <= n then return { status = 429, body = "slow down" } end; return Airs.answer(p) end
    end })
  end

  it("HTTP 429 is tried again every second", function()
    local r = H.run{ config = H.cfg.base(), request = chat("Hello"), upstream = FINE, airs = busy(5) }
    expect.nil_(r.exit)
    expect.eq(r.state.slept, 5)
  end)

  it("but not for ever: after rate_limit_wait_s without any progress the scanner counts as unavailable", function()
    local r = H.run{ config = H.cfg.base{ rate_limit_wait_s = 10 }, request = chat("Hello"), upstream = FINE, airs = busy(1000) }
    expect.eq(r.exit.status, 503)
    expect.truthy(r.state.slept >= 10 and r.state.slept < 13)
  end)

  it("0 switches the waiting off", function()
    local r = H.run{ config = H.cfg.base{ rate_limit_wait_s = 0 }, request = chat("Hello"), upstream = FINE, airs = busy(1) }
    expect.eq(r.exit.status, 503)
    expect.len(r.scans, 1)
  end)

  it("one lost piece among many is tried again; a single scan that fails isn't", function()
    local count = 0
    local airs = setmetatable({}, { __index = function() return function(p) count = count + 1; if count == 3 then return { transport = "timeout" } end; return Airs.answer(p) end end })
    local r = H.run{ config = H.cfg.base{ sse_max_scan_chars = 1000 }, request = chat(words(500)), upstream = FINE, airs = airs }
    expect.nil_(r.exit)
    r = H.run{ config = H.cfg.base(), request = chat("Hello"), upstream = FINE, airs = { { transport = "timeout" }, { action = "allow" } } }
    expect.eq(r.exit.status, 503)
    expect.len(r.scans, 1)
  end)

  it("a masked value is masked although another piece has failed and the operator lets that pass", function()
    local airs = setmetatable({}, { __index = function() return function(p)
      if (p.contents[1].prompt or ""):find("word00001", 1, true) then return { status = 500, body = "" } end
      return Airs.answer(p)
    end end })
    local r = H.run{ config = H.cfg.base{ sse_max_scan_chars = 1000, on_api_error = "allow", apply_dlp_masking = true }, request = chat(words(300) .. " " .. Airs.CARD), upstream = FINE, airs = airs }
    expect.nil_(r.exit)
    expect.contains(r.state.upstream_body, Airs.MASK)
    expect.not_contains(r.state.upstream_body, "4111")
  end)
end)

describe("what counts as a clean verdict", function()
  local function answer(a, config)
    return H.run{ config = H.cfg.base(config), request = chat("Hello"), upstream = FINE, airs = { a, { action = "allow" } } }
  end
  it("allow with a timeout or an error is none", function()
    expect.eq(answer({ action = "allow", timeout = true }).exit.status, 503)
    expect.eq(answer({ action = "allow", error = true }).exit.status, 503)
    expect.eq(answer({ action = "allow", errors = { { x = 1 } } }).exit.status, 503)
    expect.nil_(answer({ action = "allow", timeout = false, error = false }).exit)
  end)
  it("an action nobody knows blocks", function() expect.eq(answer({ action = "alert" }).exit.status, 403) end)
  it("capital letters don't matter", function() expect.nil_(answer({ action = "ALLOW" }).exit) end)
  it("a text or a profile that AIRS refuses is no outage: on_api_error doesn't open it", function()
    for _, status in ipairs({ 400, 413, 422 }) do
      expect.eq(answer({ status = status, body = "no" }, { on_api_error = "allow" }).exit.status, 503)
      expect.nil_(answer({ status = status, body = "no" }, { on_scan_error = "allow" }).exit)
    end
    expect.nil_(answer({ status = 401, body = "no" }, { on_api_error = "allow" }).exit)
  end)
end)

describe("the cache works on pieces", function()
  local mocks = require("spec.helpers.mocks")
  it("the next call of a conversation only sends what is new, on a masking route, too", function()
    mocks.reset_cache()
    local function call(s) return H.run{ config = H.cfg.base{ verdict_cache_ttl_s = 60, sse_max_scan_chars = 1000, apply_dlp_masking = true }, only = "access", request = chat(s), airs = Airs.live() } end
    local first = call(words(400))
    local second = call(words(400) .. " and one more question")
    expect.truthy(#first.scans > 4)
    expect.truthy(#second.scans <= 2, "sent again: " .. #second.scans)
    expect.eq(second.serialize.airs.cache_hits, #first.scans - 1)
  end)
  it("a card is never served from it", function()
    mocks.reset_cache()
    local conf = { verdict_cache_ttl_s = 60, apply_dlp_masking = true }
    for _ = 1, 2 do
      local r = H.run{ config = H.cfg.base(conf), only = "access", request = chat("Card " .. Airs.CARD), airs = Airs.live() }
      expect.len(r.scans, 1)
      expect.contains(r.state.upstream_body, Airs.MASK)
    end
  end)
end)
