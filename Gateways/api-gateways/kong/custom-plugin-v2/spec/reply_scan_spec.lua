-- Unit test: is every reply shown to the plugin and read? Loads the REAL handler with Kong's functions stubbed.
--   docker run --rm -v "$PWD/Kong/custom-plugin-v2:/p" -w /p -e "LUA_CPATH=/usr/local/openresty/lualib/?.so;;" --entrypoint luajit kong/kong-gateway:3.14 spec/reply_scan_spec.lua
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

for _, version in ipairs({ "3.11.0", "3.12.0.7", "3.13.0", "3.14.0", "3.15.2" }) do
  r = call({ reply = stream({ 0, "BLOCKME" }), headers = SSE, ai_proxy_streams = true, version = version })
  check("a stream behind ai-proxy is shown to the plugin on " .. version, r.exit and r.exit.status == 403)
end
for _, version in ipairs({ "3.11.0", "3.14.0", "3.15.2" }) do
  r = call({ reply = stream({ 0, "BLOCKME" }), headers = SSE, ai_proxy_streams = true, version = version, https = true })
  check("the same over HTTPS on " .. version, r.exit and r.exit.status == 403)
  check("over HTTPS, the table of the handshake can still be read, and stays as it is: " .. version, ngx.ctx.from_the_handshake == 7 and r.handshake.buffered_proxying == nil)
end
r = call({ reply = FINE, version = "3.17.0" })
check("newer versions: nothing is changed in ngx.ctx", getmetatable(ngx.ctx) == nil and not r.exit)
r = call({ body = { jsonrpc = "2.0", id = 1, method = "tools/call", params = { name = "t", arguments = {} } }, upgrade = "websocket",
           reply = cjson.encode({ jsonrpc = "2.0", id = 1, result = { content = { { type = "text", text = "BLOCKME" } } } }) })
check("the result of an MCP tool: an Upgrade header doesn't hide it", r.exit and r.exit.status == 403)

r = call({ reply = cjson.encode({ choices = { { index = 0, message = { content = "Fine." } }, { index = 1, message = { content = "BLOCKME" } } } }) })
check("two answers (`n`): both are scanned", r.exit and r.exit.status == 403)
r = call({ reply = cjson.encode({ choices = { { index = 0, message = { content = cjson.null, tool_calls = {} } }, { index = 1 }, { index = 2, message = { content = "Fine." } } } }) })
check("two answers, one of them without a text", not r.exit and r.scanned == "Fine.")

-- A body can't be a question to a model and an MCP message at once. Nobody knows which half the backend reads.
local ASK = { jsonrpc = "2.0", id = 1, method = "tools/call", params = { name = "t", arguments = {} } }
local function with(more) local out = {}; for k, x in pairs(ASK) do out[k] = x end; for k, x in pairs(more) do out[k] = x end; return out end
for name, body in pairs({ messages = { method = "ping", messages = BODY.messages }, input = { method = "tools/list", input = "Hi" }, prompt = { method = "ping", prompt = "Hi" }, inputs = { method = "ping", inputs = "Hi" },
                          contents = { method = "ping", contents = {} }, Messages = { method = "ping", Messages = BODY.messages }, ["a call and messages"] = with({ messages = BODY.messages }), ["a call and Params"] = with({ Params = {} }),
                          ["Method"] = { Method = "tools/call", Params = {}, messages = BODY.messages }, ["JSONRPC"] = { JSONRPC = "2.0", messages = BODY.messages } }) do
  r = call({ body = body, reply = FINE })
  check("a body that is both is refused: " .. name, r.exit and r.exit.status == 403)
end
r = call({ body = ASK, reply = cjson.encode({ jsonrpc = "2.0", id = 1, result = { content = {} } }) })
check("an MCP message as it should be passes", not r.exit)

-- An MCP server sends a result as JSON or as a stream, with ids, comments or other messages before it.
local function result(text) return cjson.encode({ jsonrpc = "2.0", id = 1, result = { content = { { type = "text", text = text } } } }) end
local NOTE = cjson.encode({ jsonrpc = "2.0", method = "notifications/progress", params = { progress = 1 } })
local CALL = { jsonrpc = "2.0", id = 1, method = "tools/call", params = { name = "t", arguments = {} } }
local FORMS = { ["JSON"] = "%s", ["an event"] = "event: message\ndata: %s\n\n", ["an event, \\r\\n"] = "event: message\r\ndata: %s\r\n\r\n", ["an event with an id"] = "event: message\nid: 7\ndata: %s\n\n",
                          ["only data:"] = "data: %s\n\n", ["a progress message first"] = "data: " .. NOTE .. "\n\nevent: message\ndata: %s\n\n", ["a comment first"] = ": ping\n\ndata: %s\n\n", ["a byte order mark first"] = "\239\187\191data: %s\n\ndata: " .. NOTE .. "\n\n" }
for name, form in pairs(FORMS) do
  local function sent(text) return (form:gsub("%%s", function() return result(text) end)) end
  for _, headers in ipairs(name == "JSON" and { {} } or { SSE, {} }) do                -- some servers forget to say that it is a stream
    r = call({ body = CALL, reply = sent("BLOCKME"), headers = headers })
    check("the result of an MCP tool is scanned: " .. name, r.exit and r.exit.status == 403)
    r = call({ body = CALL, reply = sent("Fine."), headers = headers })
    check("a harmless one passes: " .. name, not r.exit and tostring(r.scanned):find("Fine.", 1, true))
  end
end
r = call({ body = CALL, reply = "data: BLOCKME, no JSON\n\n", headers = SSE })
check("an event that is no JSON is scanned as it is", r.exit and r.exit.status == 403)

-- What some client reads has to be in the scan, or the reply is refused. HIDDEN is the attack in JSON's escapes.
local HIDDEN = ("BLOCKME"):gsub(".", function(c) return ("\\u%04x"):format(c:byte()) end)
local function escaped(text, more) return '{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"' .. text .. '"}]' .. (more or "") .. "}}" end
local MESSAGE = '{"jsonrpc":"2.0","id":1,%s,"error":{"code":-32000,"message":"BLOCKME"}}'
for name, o in pairs({ ["an error beside a result that is null"] = { reply = MESSAGE:format('"result":null') }, ["an error beside a harmless result"] = { reply = MESSAGE:format('"result":{"content":[]}') },
                       ["a second result in other letters"] = { reply = '{"jsonrpc":"2.0","id":1,"result":{},"Result":{"content":[{"type":"text","text":"BLOCKME"}]}}' },
                       ["the text of an error with a line that looks like an event"] = { reply = "BLOCKME\ndata: x\n\n", status = 500, headers = { ["content-type"] = "text/plain" } },
                       ["the same as a stream"] = { reply = "BLOCKME\ndata: x\n\n", status = 500, headers = SSE },
                       ["JSON with a line behind it that looks like an event"] = { reply = escaped(HIDDEN) .. "\n\ndata: " .. NOTE .. "\n\n" },
                       ["JSON behind a byte order mark"] = { reply = "\239\187\191" .. escaped(HIDDEN) }, ["JSON with half a letter"] = { reply = escaped(HIDDEN .. "\\ud83d") },
                       ["an event with half a letter"] = { reply = "data: " .. escaped(HIDDEN .. "\\ud83d") .. "\n\n", headers = SSE }, ["JSON with a number that is too large"] = { reply = escaped(HIDDEN, ',"x":1e999') },
                       ["JSON that is nested too deeply to be read here"] = { reply = escaped(HIDDEN, ',"x":' .. ("["):rep(1200) .. ("]"):rep(1200)) }, ["JSON in UTF-16"] = { reply = (escaped("BLOCKME"):gsub(".", "%0\0")) } }) do
  o.body = CALL
  r = call(o)
  check("nothing hides from the scan: " .. name, r.exit and r.exit.status == 403)
end
for name, o in pairs({ ["half a letter"] = { reply = escaped("Fine.\\ud83d") }, ["an error alone"] = { reply = '{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"Not found"}}' }, ["words"] = { reply = "Accepted", status = 202 },
                       ["a page"] = { reply = "<html>Bad gateway</html>", status = 502, headers = { ["content-type"] = "text/html" } }, ["a letter in two halves"] = { reply = escaped("Fine. \\ud83d\\ude00") } }) do
  o.body = CALL
  r = call(o)
  check("harmless replies pass: " .. name, not r.exit and r.scanned ~= "")
end
r = call({ body = CALL, reply = "BLOCKME, no JSON either" })
check("a reply that is no JSON is scanned as it is", r.exit and r.exit.status == 403)
r = call({ body = CALL, reply = '{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"BLOCKME\ndata: words"}]}}' })
check("a line in a JSON text that looks like an event doesn't hide the rest", r.exit and r.exit.status == 403)

print(("RESULTS: %d passed, %d failed"):format(passed, failed))
os.exit(failed == 0)
