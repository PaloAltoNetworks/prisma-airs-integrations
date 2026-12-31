-- Unit test: is every reply shown to the plugin and read? Loads the REAL handler with Kong's functions stubbed.
--   docker run --rm -v "$PWD/Kong/custom-plugin:/p" -w /p -e "LUA_CPATH=/usr/local/openresty/lualib/?.so;;" --entrypoint luajit kong/kong-gateway:3.14 spec/reply_scan_spec.lua
local cjson = require("cjson")
package.loaded["resty.http"] = { new = function() return {
  set_timeout = function() end, set_keepalive = function() return true end,
  request_uri = function(_, _, o)
    local c = cjson.decode(o.body).contents[1]
    SENT = c.response or (c.tool_event and c.tool_event.output)
    return { status = 200, body = cjson.encode({ action = tostring(SENT):find("BLOCKME", 1, true) and "block" or "allow", category = "x", scan_id = "s" }) }
  end } end }
-- "Packed" here: \31\139, the text, \0. Like the real library, it takes the text in pieces and stops at the end of the first one.
package.loaded["ffi-zlib"] = { inflateGzip = function(input, output, size)
  local packed, piece = "", nil
  repeat
    piece = input(size)
    if not piece then return false, "no input bytes" end
    packed = packed .. piece
  until packed:find("\0", 1, true)
  local text = packed:match("^\31\139(%Z*)")
  if text == "HUGE" then for _ = 1, 100 do local ok, why = output(string.rep(" ", 1048576)); PIECES = PIECES + 1; if not ok then return false, why end end end
  output(text)
  return true
end }

local plugin = dofile("handler.lua")
local BODY = { model = "m", messages = { { role = "user", content = "Hi" } } }
local function packed(text) return "\31\139" .. text .. "\0" end
local function answer(text, more) return cjson.encode({ choices = { { index = 0, message = { role = "assistant", content = text } } } }) end

-- One call through both phases. o: method, upgrade (the caller's header), reply, headers (of the reply), version.
local function call(o)
  local exit, cleared, sent_on = nil, {}, {}
  local headers = o.headers or {}
  SENT, PIECES = nil, 0
  -- Over HTTPS, the table of a request inherits from the one of the TLS handshake (resty/core/ctx.lua).
  local handshake = { from_the_handshake = 7 }
  handshake.__index = handshake
  ngx = { ctx = o.https and setmetatable({}, handshake) or {}, decode_base64 = function(s) return s end,
          var = { request_id = "r", upstream_upgrade = o.upgrade or "", upstream_connection = o.upgrade and "keep-alive, Upgrade" or "keep-alive" } }
  local function quiet() end
  local function stop(status, body) exit = { status = status, body = body }; error({ exit = true }) end
  local function reply_header(name) local h = headers[name:lower()]; return type(h) == "table" and h[1] or h end       -- the first one, like Kong
  local function reply_headers() return setmetatable({}, { __index = function(_, name) return headers[name:lower():gsub("_", "-")] end }) end
  kong = { version = o.version or "3.14.0",
    log = { info = quiet, warn = quiet, err = quiet, error = quiet, debug = quiet }, ctx = { shared = {}, plugin = {} },
    router = { get_service = function() return { name = "s" } end, get_route = function() return { name = "r" } end },
    request = { get_method = function() return o.method or "POST" end, get_header = function() return nil end, get_body = function() return o.body or BODY end },
    service = { request = { enable_buffering = function() ngx.ctx.buffered_proxying = true end, set_header = function(k, v) sent_on[k] = v end },
                response = { get_header = reply_header, get_headers = reply_headers, get_raw_body = function() return o.reply end } },
    response = { exit = stop, get_status = function() return o.status or 200 end, get_header = reply_header, get_raw_body = function() return o.reply end, set_header = quiet,
                 clear_header = function(k) cleared[k] = true end } }
  ngx.ctx.buffered_body = o.reply
  local config = { api_key = "k", profile_name = "p", api_endpoint = "https://x", scan_sse_responses = true }
  local function run(phase)
    local ok, e = pcall(phase, plugin, config)
    if not ok and not (type(e) == "table" and e.exit) then error(e, 0) end
  end
  run(plugin.access)
  local upgraded = ngx.var.upstream_upgrade ~= ""
  if not exit and o.ai_proxy_streams then ngx.ctx.buffered_proxying = nil end       -- Kong 3.11 to 3.15 do this
  local seen = not upgraded and ngx.ctx.buffered_proxying == true                    -- else Kong runs no response phase
  if not exit and seen then run(plugin.response) end
  return { exit = exit, seen = seen, handshake = handshake, upgraded = upgraded, cleared = cleared, sent_on = sent_on, scanned = SENT }
end

local passed, failed = 0, 0
local function check(name, ok) if ok then passed = passed + 1 else failed = failed + 1; print("[FAIL] " .. name) end end
local BAD, FINE = answer("BLOCKME"), answer("Fine.")

local r = call({ reply = BAD })
check("a reply with a finding is refused", r.exit and r.exit.status == 403)
r = call({ reply = FINE })
check("a harmless reply passes", not r.exit and r.scanned == "Fine.")
check("the backend is asked for a plain reply", r.sent_on["Accept-Encoding"] == "identity")

r = call({ reply = BAD, upgrade = "websocket" })
check("an Upgrade header on a POST: the reply is scanned all the same", r.exit and r.exit.status == 403 and not r.upgraded)
r = call({ reply = FINE, upgrade = "websocket" })
check("an Upgrade header on a POST: a harmless reply passes", not r.exit and r.scanned == "Fine.")
r = call({ reply = FINE, upgrade = "websocket", method = "GET" })
check("a WebSocket handshake is refused", r.exit and r.exit.status == 403)

local GZIP = { ["content-encoding"] = "gzip" }
r = call({ reply = packed(BAD), headers = GZIP })
check("a reply packed with gzip is scanned", r.exit and r.exit.status == 403)
check("the refusal is not marked as packed", r.cleared["Content-Encoding"])
r = call({ reply = packed(FINE), headers = GZIP })
check("a harmless reply packed with gzip passes", not r.exit and r.scanned == "Fine.")
r = call({ reply = FINE, headers = GZIP })
check("a reply that ai-proxy has unpacked is read as it is", not r.exit and r.scanned == "Fine.")
r = call({ reply = "\27\42", headers = { ["content-encoding"] = "br" } })
check("a reply packed in another way is refused", r.exit and r.exit.status == 403)
r = call({ reply = "\120\156 packed", headers = GZIP })
check("zlib's own packing under the name gzip is refused, too: some clients read it", r.exit and r.exit.status == 403)
r = call({ reply = "", headers = { ["content-encoding"] = "br" } })
check("an empty reply passes, whatever its headers say", not r.exit)
r = call({ reply = packed(FINE) .. packed(BAD), headers = GZIP })
check("two packed texts, one behind the other: only the first can be read here, so the reply is refused", r.exit and r.exit.status == 403)
r = call({ reply = packed(BAD), headers = { ["content-encoding"] = { "identity", "gzip" } } })
check("Content-Encoding twice: both count", r.exit and r.exit.status == 403)
r = call({ reply = packed("HUGE"), headers = GZIP })
check("a small reply that unpacks to a huge one is refused, and not unpacked to the end", r.exit and r.exit.status == 403 and PIECES < 20)
for _, word in ipairs({ "none", "utf-8", "UTF8", "identity" }) do
  r = call({ reply = FINE, headers = { ["content-encoding"] = word } })
  check("a reply that isn't packed passes, although Content-Encoding says " .. word, not r.exit and r.scanned == "Fine.")
  r = call({ reply = BAD, headers = { ["content-encoding"] = word } })
  check("and it is scanned: " .. word, r.exit and r.exit.status == 403)
end

local function stream(...)
  local out = {}
  for _, piece in ipairs({ ... }) do out[#out + 1] = "data: " .. cjson.encode({ choices = { { index = piece[1], delta = { content = piece[2] } } } }) .. "\n\n" end
  return table.concat(out) .. "data: [DONE]\n\n"
end
local SSE = { ["content-type"] = "text/event-stream" }
r = call({ reply = stream({ 0, "BLO" }, { 0, "CKME" }), headers = SSE })
check("a stream: the pieces are put together", r.exit and r.exit.status == 403)
r = call({ reply = stream({ 0, "BLO" }, { 1, "words" }, { 0, "CKME" }, { 1, " here" }), headers = SSE })
check("a stream with two answers: each one is put together on its own", r.exit and r.exit.status == 403 and r.scanned == "BLOCKME\nwords here")
r = call({ reply = stream({ 0, "Fine" }, { 0, "." }), headers = SSE })
check("a harmless stream passes", not r.exit and r.scanned == "Fine.")

print(("RESULTS: %d passed, %d failed"):format(passed, failed))
os.exit(failed == 0)
