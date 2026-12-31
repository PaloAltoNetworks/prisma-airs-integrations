-- kong/plugins/prisma-airs-intercept/handler.lua
-- Patched version: Bedrock Converse format + MCP tool_event support
--                  + buffered SSE (text/event-stream) response scanning

local http = require("resty.http")
local cjson = require("cjson")

local SecurePrismaAIRSHandler = {
    PRIORITY = 1000,
    VERSION = "0.2.3",
}

local function log_error(reason, verdict)
    pcall(function()
        kong.log.error("SecurePrismaAIRSHandler: Blocking. Verdict: " ..
            tostring(verdict) .. ", Reason: " .. tostring(reason))
    end)
end

local function log_debug(config, msg)
    if not (config and config.debug) then return end
    pcall(function()
        kong.log.info("SecurePrismaAIRSHandler: " .. tostring(msg))
    end)
end

-- ============================================================================
-- Dynamic AIRS profile selection from a signed JWT claim
--   Choose the AIRS security profile per request from a claim in the caller's
--   ALREADY-VALIDATED bearer token, so one shared gateway applies app-specific
--   guardrails without a gateway per app. This plugin runs at PRIORITY 1000,
--   i.e. AFTER kong `jwt` (1450) and `openid-connect` (1050), so the signature
--   is verified before we decode the payload. A signed claim is unspoofable
--   where a header (X-Prisma-Profile) is not. If no auth plugin precedes us,
--   no valid claim is present and selection falls CLOSED to fallback_profile_name.
--   Pure helpers are exposed on `._profile` for tests.
-- ============================================================================

-- base64url -> bytes (JWT segments are base64url, unpadded).
local function b64url_decode(input)
    if not input then return nil end
    input = input:gsub("-", "+"):gsub("_", "/")
    local rem = #input % 4
    if rem == 2 then input = input .. "=="
    elseif rem == 3 then input = input .. "="
    elseif rem == 1 then return nil end
    return ngx.decode_base64(input)
end

-- Pure: read one claim from a bearer token's payload. Does NOT verify the
-- signature (the upstream auth plugin already did); only decodes the payload.
local function get_claim(auth_header, claim_name)
    if not auth_header or not claim_name then return nil end
    local token = auth_header:match("^[Bb]earer%s+(.+)$") or auth_header
    local payload_b64 = token:match("^[^%.]+%.([^%.]+)%.")
    if not payload_b64 then return nil end
    local json = b64url_decode(payload_b64)
    if not json then return nil end
    local ok, claims = pcall(cjson.decode, json)
    if not ok or type(claims) ~= "table" then return nil end
    return claims[claim_name]
end

-- Pure: resolve the profile name from config + the Authorization header value.
--   config.profile_claim          claim that selects the profile (e.g. risk_tier)
--   config.profile_claim_map      { claim_value = profile_name }
--   config.fallback_profile_name  strict profile for missing/unmapped claim
--   config.profile_name           static default (legacy / no claim configured)
-- Returns: profile_name, source (for logging). Missing/unmapped claim fails CLOSED.
local function resolve_profile(config, auth_header)
    if not config.profile_claim or config.profile_claim == "" then
        return config.profile_name, "static"
    end
    local fallback = config.fallback_profile_name or config.profile_name
    local value = get_claim(auth_header, config.profile_claim)
    if value == nil then
        return fallback, "fallback:no-claim"
    end

    -- The claim may be a scalar (e.g. risk_tier) or a list (Entra groups/roles
    -- are arrays). Normalize to an ordered list of string candidates. A token
    -- typically carries a single group, but iterating is also safe if a list
    -- ever has more than one value (first mapped value wins).
    local candidates = {}
    if type(value) == "table" then
        for _, v in ipairs(value) do candidates[#candidates + 1] = tostring(v) end
    else
        candidates[1] = tostring(value)
    end
    if #candidates == 0 then
        return fallback, "fallback:empty-claim"
    end

    local map = config.profile_claim_map
    if map and next(map) ~= nil then
        for _, cv in ipairs(candidates) do
            local mapped = map[cv]
            if mapped then return mapped, "claim-map:" .. cv end
        end
        return fallback, "fallback:unmapped:" .. candidates[1]
    end
    -- Direct mode: the (single) claim value is itself the profile name.
    return candidates[1], "claim-direct:" .. candidates[1]
end

-- Request-scoped: resolve once, memoize across access/response phases via
-- kong.ctx.shared, log the choice, and stamp an audit header.
local function resolve_profile_name(config)
    local cached = kong.ctx.shared.airs_profile_name
    if cached then return cached end
    local name, source = resolve_profile(config, kong.request.get_header("authorization"))
    kong.ctx.shared.airs_profile_name = name
    log_debug(config, "Resolved AIRS profile: " .. tostring(name) .. " (" .. source .. ")")
    pcall(function() kong.service.request.set_header("X-AIRS-Profile-Used", name) end)
    return name
end

-- ============================================================================
-- Buffered SSE (text/event-stream) response scanning
--   Detect a streamed response, reconstruct the assistant text + tool-call args
--   from the fully buffered body, and scan that with AIRS. Buffered only --
--   no token-by-token streaming. Pure helpers are exposed on `._sse` for tests.
-- ============================================================================

-- Pure: case-insensitive check for "text/event-stream" in a content-type string.
local function is_sse_content_type(ct)
    if type(ct) ~= "string" then return false end
    return string.find(string.lower(ct), "text/event-stream", 1, true) ~= nil
end

-- Kong-coupled: read the response content-type. kong.response.* is the documented
-- response-phase call; fall back to kong.service.response.* (pcall-guarded).
local function get_response_content_type()
    local ok, ct = pcall(kong.response.get_header, "content-type")
    if ok and ct then return ct end
    local ok2, ct2 = pcall(kong.service.response.get_header, "content-type")
    if ok2 then return ct2 end
    return nil
end

local function is_sse_response()
    return is_sse_content_type(get_response_content_type())
end

-- Kong-coupled: no plugin can read what goes through a WebSocket connection, so this route
-- opens none. A handshake is always a GET: in every other call the Upgrade header means
-- nothing, and is taken out.
local function opens_websocket()
    local function asked()
        local ok, kong_does = pcall(function() return ngx.var.upstream_upgrade end)
        return ok and kong_does ~= nil and kong_does ~= ""
    end
    if kong.request.get_method() ~= "GET" and asked() then
        pcall(function() ngx.var.upstream_upgrade, ngx.var.upstream_connection = "", "keep-alive" end)
    end
    return asked()
end

-- Kong-coupled: Kong's AI plugins run behind this one. In 3.11 to 3.15, they set
-- ngx.ctx.buffered_proxying to nil for a call that wants a stream: then no `response` phase
-- comes. As a default of the table, the value outlives that. Kong takes the default away
-- before it uses the table for another request (tablepool).
local function keep_buffering()
    local major, minor = string.match(tostring(kong.version), "^(%d+)%.(%d+)")
    local version = (tonumber(major) or 0) * 1000 + (tonumber(minor) or 0)
    if version < 3011 or version > 3015 then return end
    pcall(function()
        if ngx.ctx.buffered_proxying then
            ngx.ctx.buffered_proxying = nil
            -- Over HTTPS the table has a default already, the one of the handshake: it stays, behind this one.
            setmetatable(ngx.ctx, { __index = setmetatable({ buffered_proxying = true }, getmetatable(ngx.ctx)) })
        end
    end)
end

-- What a server writes into Content-Encoding although the reply isn't packed. "none" keeps a proxy from packing a stream.
local NOT_PACKED = { identity = true, none = true, ["utf-8"] = true, utf8 = true }
local MOST_BYTES = 16 * 1024 * 1024

-- Unpacks gzip. Returns nil if that isn't possible, if the text is longer than MOST_BYTES, or if anything stands behind
-- the packed text: a client may read that, too.
local function unpacked(body)
    local found, zlib = pcall(require, "ffi-zlib")
    if not found then return nil end
    local at, size, out = 1, 0, {}
    local function input(most)
        -- The last stretch goes byte by byte, so that `at` shows where the packed text ends.
        local n = #body - at + 1 > most and most or 1
        at = at + n
        local piece = string.sub(body, at - n, at - 1)
        return piece ~= "" and piece or nil
    end
    local function output(piece)
        size = size + #piece
        if size > MOST_BYTES then return nil, "too long" end
        out[#out + 1] = piece
        return true
    end
    local ran, done = pcall(zlib.inflateGzip, input, output, 4096)
    return ran and done and at > #body and table.concat(out) or nil
end

-- Kong-coupled: the reply as text. A reply packed with gzip is unpacked for the scan.
-- Returns nil if it can't be read.
local function readable(body)
    -- A server can send the header more than once: all of them count.
    local header = (kong.service.response.get_headers(1000) or {})["Content-Encoding"] or ""
    local packing
    for word in string.gmatch(string.lower(type(header) == "table" and table.concat(header, ",") or header), "[^%s,]+") do
        if not NOT_PACKED[word] then packing = packing and "more than one" or word end
    end
    if not packing or body == "" then return body end
    if packing ~= "gzip" and packing ~= "x-gzip" then return nil end
    if string.sub(body, 1, 2) ~= "\31\139" then
        -- zlib's own packing under the name gzip: some clients unpack that, too.
        local one, two = string.byte(body, 1, 2)
        if two and one % 16 == 8 and (one * 256 + two) % 31 == 0 then return nil end
        -- ai-proxy on the same route may have unpacked it already.
        return body
    end
    return unpacked(body)
end

-- Kong-coupled: read the full buffered response body. Shared by MCP + LLM + SSE
-- paths; doc-preferred call first, upstream's call as fallback (pcall-guarded).
local function get_buffered_body()
    local ok, b = pcall(kong.response.get_raw_body)
    if ok and b and b ~= "" then return b end
    local ok2, b2 = pcall(kong.service.response.get_raw_body)
    if ok2 and b2 and b2 ~= "" then return b2 end
    return nil
end

-- Pure: parse a buffered SSE body into an ordered list of `data:` payload strings.
-- Handles LF and CRLF; preserves empty `data:` lines inside a multi-line event;
-- skips an event only when its joined payload is empty; ignores `[DONE]`.
local function parse_sse(raw)
    local payloads = {}
    if type(raw) ~= "string" or raw == "" then return payloads end

    raw = raw:gsub("\r\n", "\n"):gsub("\r", "\n")

    local data_lines = {}
    local function flush_event()
        if #data_lines == 0 then return end
        local joined = table.concat(data_lines, "\n")
        data_lines = {}
        if joined == "" then return end
        -- skip [DONE] after trimming surrounding whitespace (spacing varies by provider)
        local trimmed = joined:gsub("^%s+", ""):gsub("%s+$", "")
        if trimmed == "[DONE]" then return end
        payloads[#payloads + 1] = joined
    end

    -- append a trailing newline so the final event (no trailing blank line) flushes
    for line in (raw .. "\n"):gmatch("([^\n]*)\n") do
        if line == "" then
            flush_event()
        else
            local data = line:match("^data:(.*)$")
            if data then
                data = data:gsub("^ ", "")  -- strip exactly one optional leading space
                data_lines[#data_lines + 1] = data
            end
            -- non-data lines (event:/id:/retry:/comments) are ignored, do not flush
        end
    end
    flush_event()

    return payloads
end

-- Pure extractors. Each takes the FULL decoded item list ({ raw, decoded }) and
-- walks it once, appending text + tool-call args in stream order.

local function extract_openai_chat(items)
    -- With `n`, the pieces of several answers alternate in one stream: each answer is put together on its own.
    local answers, order = {}, {}
    for _, it in ipairs(items) do
        local d = it.decoded
        if type(d) == "table" and type(d.choices) == "table" then
            for i, ch in ipairs(d.choices) do
                local number = tonumber(ch.index) or i - 1
                local out = answers[number]
                if not out then
                    out = {}
                    answers[number] = out
                    order[#order + 1] = number
                end
                local delta = ch.delta
                if type(delta) == "table" then
                    if type(delta.content) == "string" then
                        out[#out + 1] = delta.content
                    end
                    if type(delta.tool_calls) == "table" then
                        for _, tc in ipairs(delta.tool_calls) do
                            local fn = tc["function"]
                            if type(fn) == "table" then
                                if type(fn.name) == "string" then out[#out + 1] = fn.name end
                                if type(fn.arguments) == "string" then out[#out + 1] = fn.arguments end
                            end
                        end
                    end
                end
            end
        end
    end
    local texts = {}
    for _, number in ipairs(order) do
        local text = table.concat(answers[number])
        if text ~= "" then texts[#texts + 1] = text end
    end
    return table.concat(texts, "\n")
end

local function extract_anthropic_messages(items)
    local out = {}
    for _, it in ipairs(items) do
        local d = it.decoded
        if type(d) == "table" and d.type == "content_block_delta" and type(d.delta) == "table" then
            local dt = d.delta
            if dt.type == "text_delta" and type(dt.text) == "string" then
                out[#out + 1] = dt.text
            elseif dt.type == "input_json_delta" and type(dt.partial_json) == "string" then
                out[#out + 1] = dt.partial_json
            end
        end
    end
    return table.concat(out)
end

local function extract_openai_responses(items)
    local out = {}
    local saw_delta = {}

    local function family_of(t)
        return (t:gsub("%.delta$", ""):gsub("%.done$", ""))
    end
    local function key_of(d, fam)
        -- Compose ALL present identifiers so distinct content blocks under the same
        -- output item (which may share output_index but differ in content_index, or
        -- vice versa) never collide on the .done-fallback key.
        return table.concat({
            fam,
            tostring(d.item_id or ""),
            tostring(d.output_index or ""),
            tostring(d.content_index or ""),
        }, "|")
    end

    for _, it in ipairs(items) do
        local d = it.decoded
        if type(d) == "table" and type(d.type) == "string" then
            local t = d.type
            if t:match("^response%.") and t:match("%.delta$") then
                if type(d.delta) == "string" then
                    saw_delta[key_of(d, family_of(t))] = true
                    out[#out + 1] = d.delta
                end
            elseif t:match("^response%.") and t:match("%.done$") then
                -- .done is a fallback: fold its full value only if that key saw no delta
                -- (.done follows its deltas in real streams, so saw_delta is already set)
                if not saw_delta[key_of(d, family_of(t))] then
                    for _, f in ipairs({ "text", "arguments", "input", "code", "refusal" }) do
                        if type(d[f]) == "string" then
                            out[#out + 1] = d[f]
                            break
                        end
                    end
                end
            end
        end
    end
    return table.concat(out)
end

-- Pure: detect provider from decoded payloads (scan until a signature is found).
local function detect_provider(items)
    for _, it in ipairs(items) do
        local d = it.decoded
        if type(d) == "table" then
            if type(d.choices) == "table" then
                for _, ch in ipairs(d.choices) do
                    if type(ch.delta) == "table" then return "openai_chat" end
                end
            end
            if type(d.type) == "string" then
                if d.type:match("^response%.") then return "openai_responses" end
                if d.type == "content_block_delta" or d.type == "content_block_start"
                    or d.type == "content_block_stop" or d.type:match("^message_") then
                    return "anthropic_messages"
                end
            end
        end
    end
    return nil
end

-- Pure: reconstruct the assistant text (+ tool-call args) from a buffered SSE body.
local function reconstruct_sse_text(raw, provider)
    provider = provider or "auto"
    local payloads = parse_sse(raw)
    if #payloads == 0 then return "" end

    if provider == "raw" then
        return table.concat(payloads)
    end

    local items = {}
    for i, p in ipairs(payloads) do
        local ok, decoded = pcall(cjson.decode, p)
        items[i] = { raw = p, decoded = ok and decoded or nil }
    end

    local function run(p)
        if p == "openai_chat" then return extract_openai_chat(items) end
        if p == "openai_responses" then return extract_openai_responses(items) end
        if p == "anthropic_messages" then return extract_anthropic_messages(items) end
        return ""
    end

    local text
    if provider == "auto" then
        local detected = detect_provider(items)
        text = detected and run(detected) or ""
    else
        text = run(provider)
    end

    if not text or text == "" then
        -- fallback: concatenate only the payloads that failed JSON decode (raw/plain text).
        -- A metadata-only JSON stream therefore reconstructs to "" (nothing scanned).
        local raws = {}
        for _, it in ipairs(items) do
            if it.decoded == nil then raws[#raws + 1] = it.raw end
        end
        text = table.concat(raws)
    end

    return text or ""
end

-- ============================================================================

local function extract_prompt(request_body)
    if not request_body then return nil end

    if type(request_body.messages) == "table" then
        for _, message in ipairs(request_body.messages) do
            if message.role == "user" then
                local content = message.content
                if type(content) == "table" then
                    -- Bedrock Converse format: content is an array of objects like [{"text":"Hello"}]
                    if content[1] and content[1].text then
                        return content[1].text
                    end
                    -- Fallback: try to serialize the table
                    local ok, serialized = pcall(cjson.encode, content)
                    if ok then
                        return serialized
                    end
                    return nil
                elseif type(content) == "string" then
                    return content
                end
            end
        end
    end

    -- OpenAI Responses API: top-level `input` (string, or array of input items).
    local input = request_body.input
    if type(input) == "string" then
        return input
    elseif type(input) == "table" then
        local parts = {}
        for _, item in ipairs(input) do
            if type(item) == "string" then
                parts[#parts + 1] = item
            elseif type(item) == "table" and (item.role == nil or item.role == "user") then
                local c = item.content
                if type(c) == "string" then
                    parts[#parts + 1] = c
                elseif type(c) == "table" then
                    for _, part in ipairs(c) do
                        if type(part) == "string" then
                            parts[#parts + 1] = part
                        elseif type(part) == "table" and type(part.text) == "string"
                            and (part.type == nil or part.type == "input_text") then
                            parts[#parts + 1] = part.text
                        end
                    end
                end
            end
        end
        if #parts > 0 then
            return table.concat(parts, " ")
        end
    end

    return nil
end

local function is_mcp_request(request_body)
    if not request_body then return false, nil end

    -- Check for JSON-RPC method field (MCP uses JSON-RPC 2.0)
    if request_body.method then
        return true, request_body.method
    end

    -- Check for jsonrpc field
    if request_body.jsonrpc then
        return true, request_body.method or "unknown"
    end

    return false, nil
end

-- Pure: could a body be read as an MCP message and as something else, too? An MCP message has these members and no others.
-- Some programs read a name in any letters ("Method").
local MCP_MEMBERS = { jsonrpc = true, id = true, method = true, params = true, result = true, error = true }
local function reads_two_ways(body, is_mcp)
    for name in pairs(body) do
        if is_mcp and not MCP_MEMBERS[name] then return true end
        local plain = type(name) == "string" and string.lower(name)
        if not is_mcp and (plain == "method" or plain == "jsonrpc") then return true end
    end
    return false
end

local function is_mcp_control_message(method)
    -- These MCP methods are protocol handshakes with no scannable content
    local control_methods = {
        ["initialize"] = true,
        ["initialized"] = true,
        ["ping"] = true,
        ["notifications/initialized"] = true,
        ["tools/list"] = true,
        ["resources/list"] = true,
        ["prompts/list"] = true,
    }
    return control_methods[method] or false
end

-- cjson, but a number such as 1e999 can be written, too.
local any_number = cjson
if cjson.new then
    any_number = cjson.new()
    any_number.encode_invalid_numbers(true)
end

-- Pure: the text of one MCP message: its result, or all of it if anything stands beside the result, because some clients
-- read an error first. What isn't JSON is taken as it is. Returns nil for JSON that can't be read here, because a client
-- may read it.
local function mcp_message_text(text)
    text = text:gsub("^\239\187\191", "")                  -- a byte order mark
    local ok, message = pcall(cjson.decode, text)
    if not ok then
        -- Half of a letter: JavaScript leaves it when it cuts a text. cjson can't read it, clients can.
        ok, message = pcall(cjson.decode, (text:gsub("\\u[dD][89a-fA-F]%x%x", "\\ufffd")))
    end
    if not ok and text:find("^%s*[{%[]") then return nil end
    if not ok or type(message) ~= "table" then return text end
    local alone = message.result ~= nil
    for name in pairs(message) do
        alone = alone and (name == "result" or name == "id" or name == "jsonrpc")
    end
    local encoded, json = pcall(any_number.encode, alone and message.result or message)
    return encoded and json or nil
end

-- Kong-coupled: everything a client can read in the reply of an MCP server: one message as JSON, or a stream (SSE), in which
-- ids, comments and other messages can stand before the result. If a reply isn't marked as a stream, or is an error, clients
-- show all of it. Returns nil if a part of it can't be read here.
local function mcp_reply_text(body)
    if body:find("%z") then return nil end                 -- UTF-16, or no text at all
    local events = parse_sse((body:gsub("^\239\187\191", "")))
    local ok, status = pcall(kong.response.get_status)
    local stream = is_sse_response() and #events > 0 and not (ok and status >= 300)
    local texts = {}
    if not stream then
        texts[1] = mcp_message_text(body)
        if not texts[1] then return nil end
    end
    for _, event in ipairs(events) do
        local text = mcp_message_text(event)
        if stream and not text then return nil end
        texts[#texts + 1] = text or event
    end
    return table.concat(texts, "\n")
end

-- Returns the payload, or nil and a reason if the reply can't be read completely.
local function build_mcp_tool_event_payload(config, request_body, response_body)
    local method = request_body.method or "unknown"
    local params = request_body.params or {}

    local tool_name = "unknown"
    local input_str = ""

    if method == "tools/call" then
        tool_name = params.name or "unknown"
        local ok, encoded = pcall(cjson.encode, params.arguments or {})
        input_str = ok and encoded or "{}"
    else
        local ok, encoded = pcall(cjson.encode, params)
        input_str = ok and encoded or "{}"
    end

    local output_str = ""
    if response_body then
        output_str = mcp_reply_text(response_body)
        if not output_str then return nil, "The reply of the MCP server can't be read here, so it can't be scanned." end
    end

    local request_id = kong.request.get_header("Kong-Request-ID")
        or kong.ctx.shared.request_id
        or ngx.var.request_id
        or "unknown"

    local payload = {
        tr_id = request_id,
        ai_profile = { profile_name = resolve_profile_name(config) },
        contents = { {
            tool_event = {
                metadata = {
                    ecosystem = "mcp",
                    method = method,
                    server_name = config.app_name and ("kong-" .. config.app_name) or "kong",
                    tool_invoked = tool_name,
                },
                input = input_str,
                output = output_str,
            }
        } },
        metadata = {
            app_name = config.app_name and ("kong-" .. config.app_name) or "kong",
            app_user = "mcp-client",
            ai_model = "mcp"
        }
    }

    return payload
end

local function build_prompt_payload(config, scan_type, request_body, response_body)
    local prompt_to_scan = extract_prompt(request_body)

    if not prompt_to_scan or prompt_to_scan == "" then
        return nil, "Could not find a user prompt in the request payload."
    end

    log_debug(config,
        "Extracted prompt: " .. string.sub(prompt_to_scan, 1, 100) .. (string.len(prompt_to_scan) > 100 and "..." or ""))

    local content_object = { prompt = prompt_to_scan }

    if scan_type == "response" and response_body then
        local ok, decoded_response = pcall(cjson.decode, response_body)
        if ok and decoded_response then
            -- OpenAI format
            if decoded_response.choices and decoded_response.choices[1] then
                -- With `n`, there are several answers.
                local texts = {}
                for _, choice in ipairs(decoded_response.choices) do
                    local message = type(choice) == "table" and choice.message
                    local text = type(message) == "table" and message.content
                    if type(text) == "string" and text ~= "" then texts[#texts + 1] = text end
                end
                content_object.response = table.concat(texts, "\n")
                -- Bedrock Converse format
            elseif decoded_response.output and decoded_response.output.message then
                local resp_content = decoded_response.output.message.content
                if type(resp_content) == "table" and resp_content[1] and resp_content[1].text then
                    content_object.response = resp_content[1].text
                elseif type(resp_content) == "string" then
                    content_object.response = resp_content
                end
            end
        end
        if type(content_object.response) ~= "string" or content_object.response == "" then
            kong.log.warn("SecurePrismaAIRSHandler: No text in a known format found in the reply, so nothing of it was scanned.")
        end
    end

    local request_id = kong.request.get_header("Kong-Request-ID")
        or kong.ctx.shared.request_id
        or ngx.var.request_id
        or "unknown"

    local service_name = "unknown"
    local svc = kong.router.get_service()
    if svc then service_name = svc.name or "unknown" end

    local payload = {
        tr_id = request_id,
        ai_profile = { profile_name = resolve_profile_name(config) },
        contents = { content_object },
        metadata = {
            app_name = config.app_name and ("kong-" .. config.app_name) or "kong",
            app_user = service_name,
            ai_model = request_body.model or "bedrock"
        }
    }

    return payload, nil
end

local function send_scan(config, payload)
    local ok_enc, request_payload_json = pcall(cjson.encode, payload)
    if not ok_enc then
        return "error", "Internal plugin error: Could not encode payload."
    end

    log_debug(config, "Sending scan payload: " .. string.sub(request_payload_json, 1, 500))

    local httpc = http.new()
    httpc:set_timeout(config.timeout_ms or 5000)

    local res, err = httpc:request_uri(config.api_endpoint, {
        method = "POST",
        body = request_payload_json,
        headers = {
            ["Content-Type"] = "application/json",
            ["Accept"] = "application/json",
            ["x-pan-token"] = config.api_key
        },
        ssl_verify = config.ssl_verify
    })

    if not res then
        pcall(function() httpc:set_keepalive() end)
        return "error", "API call failed: " .. tostring(err)
    end

    local res_body_str = res.body
    pcall(function() httpc:set_keepalive() end)

    if res.status ~= 200 then
        local reason = "API returned non-200 status: " .. res.status
        if res_body_str and res_body_str ~= "" then
            reason = reason .. " Body: " .. string.sub(res_body_str, 1, 500)
        end
        return "error", reason
    end

    if not res_body_str or res_body_str == "" then
        return "error", "API response body was empty, despite 200 OK status."
    end

    local ok_dec, res_body_json = pcall(cjson.decode, res_body_str)
    if not ok_dec then
        return "error", "Failed to decode API response JSON: " .. tostring(res_body_json)
    end

    log_debug(config,
        "AIRS verdict: " .. tostring(res_body_json.action) .. " category: " .. tostring(res_body_json.category))

    local action = res_body_json and res_body_json.action
    if not action then
        return "error", "'action' field not found in API response."
    end

    return action, "Verdict received from security scan."
end

-- Pure: HTTP status a non-allow send_scan verdict maps to (nil if allowed).
--   "allow" -> nil (proceed)
--   "error" -> 503 (could not get a verdict: AIRS unreachable / non-200 / undecodable;
--               fail closed -- the scanner, not the content, is the problem)
--   anything else -> 403 (genuine AIRS policy block)
local function verdict_status(verdict)
    if verdict == "allow" then return nil end
    if verdict == "error" then return 503 end
    return 403
end

-- Kong-coupled: deny a request/response based on a non-allow verdict and halt.
-- Detailed reason is logged server-side only; the client gets a generic body.
local function deny(verdict, reason, block_message)
    log_error(reason, verdict)
    -- The refusal isn't packed, whatever the reply was.
    kong.response.clear_header("Content-Encoding")
    if verdict_status(verdict) == 503 then
        return kong.response.exit(503, { message = "Security scanning temporarily unavailable." })
    end
    return kong.response.exit(403, { message = block_message })
end


-- ACCESS PHASE
function SecurePrismaAIRSHandler:access(config)
    log_debug(config, "Access phase triggered.")
    kong.service.request.enable_buffering()

    if opens_websocket() then
        log_error("A WebSocket connection was asked for, and no plugin can read what goes through it.", "blocked")
        return kong.response.exit(403, { message = "Request blocked by security policy." })
    end
    keep_buffering()
    -- A packed reply can't be read, so the backend is asked for a plain one.
    kong.service.request.set_header("Accept-Encoding", "identity")

    local request_body, err = kong.request.get_body()
    if err or not request_body then
        log_error("Could not get request body: " .. tostring(err), "blocked")
        return kong.response.exit(400, { message = "Invalid or unreadable request body." })
    end

    -- Check if this is an MCP request
    local is_mcp, mcp_method = is_mcp_request(request_body)

    if type(request_body) == "table" and reads_two_ways(request_body, is_mcp) then
        log_error("The body can be read as an MCP message and as something else, too, so it can't be scanned as one of them.", "blocked")
        return kong.response.exit(403, { message = "Request blocked by security policy." })
    end

    if is_mcp then
        log_debug(config, "MCP request detected, method: " .. tostring(mcp_method))

        -- MCP control messages (initialize, tools/list, etc.) - bypass scanning
        if is_mcp_control_message(mcp_method) then
            log_debug(config, "MCP control message (" .. mcp_method .. ") - bypassing AIRS scan")
            kong.ctx.shared.request_body = request_body
            kong.ctx.shared.is_mcp = true
            kong.ctx.shared.mcp_bypassed = true
            return
        end

        -- MCP tools/call - scan using tool_event format
        local payload = build_mcp_tool_event_payload(config, request_body, nil)
        local verdict, reason = send_scan(config, payload)

        if verdict ~= "allow" then
            return deny(verdict, reason, "MCP request blocked by security policy.")
        end

        log_debug(config, "MCP scan allowed for method: " .. mcp_method)
        kong.ctx.shared.request_body = request_body
        kong.ctx.shared.is_mcp = true
        return
    end

    -- Standard LLM prompt scanning
    local payload, payload_err = build_prompt_payload(config, "prompt", request_body, nil)

    if not payload then
        log_error(payload_err, "blocked")
        return kong.response.exit(403, { message = "Request blocked by security policy." })
    end

    local verdict, reason = send_scan(config, payload)

    if verdict ~= "allow" then
        return deny(verdict, reason, "Request blocked by security policy.")
    end

    log_debug(config, "Prompt scan allowed.")
    kong.ctx.shared.request_body = request_body
end

-- Pure (unit-testable) decision for over-cap reconstructed SSE text.
-- Returns { exceeded, blocked, text }. blocked=true (fail-closed, the secure
-- default) => caller emits 403; fail-open => caller scans text[1..max].
local function apply_scan_limit(text, max, fail_closed)
    max = max or 20000
    if not text or #text <= max then
        return { exceeded = false, blocked = false, text = text }
    end
    if fail_closed then
        return { exceeded = true, blocked = true, text = nil }
    end
    return { exceeded = true, blocked = false, text = string.sub(text, 1, max) }
end

-- RESPONSE PHASE
function SecurePrismaAIRSHandler:response(config)
    log_debug(config, "Response phase triggered.")

    -- Skip response scanning for bypassed MCP control messages
    if kong.ctx.shared.mcp_bypassed then
        log_debug(config, "Skipping response scan for MCP control message.")
        return
    end

    local original_request_body = kong.ctx.shared.request_body

    -- Read the full buffered response body via the shared helper (documented
    -- response-phase PDK call first, upstream's call as fallback).
    local response_body_str = get_buffered_body()

    if not response_body_str or response_body_str == "" then
        kong.log.warn("SecurePrismaAIRSHandler: No response body found in response phase.")
        return
    end

    if not original_request_body then
        kong.log.warn("SecurePrismaAIRSHandler: Original request context not found. Skipping response scan.")
        return
    end

    response_body_str = readable(response_body_str)
    if not response_body_str then
        return deny("blocked", "The reply is packed in a way that can't be read here, so it can't be scanned.",
                    "Response blocked by security policy.")
    end

    -- MCP response scanning
    if kong.ctx.shared.is_mcp then
        local payload, unreadable = build_mcp_tool_event_payload(config, original_request_body, response_body_str)
        if not payload then return deny("blocked", unreadable, "MCP response blocked by security policy.") end
        local verdict, reason = send_scan(config, payload)

        if verdict ~= "allow" then
            return deny(verdict, reason, "MCP response blocked by security policy.")
        end

        log_debug(config, "MCP response scan allowed.")
        return
    end

    -- Buffered SSE (text/event-stream) response scanning (LLM path only; MCP handled above).
    -- Reconstruct the assistant text from the buffered SSE frames, then feed it through the
    -- existing build_prompt_payload via the OpenAI envelope shape so the scan path is reused.
    if config.scan_sse_responses and is_sse_response() then
        local provider = config.sse_provider or "auto"

        if config.sse_set_observability_headers then
            pcall(kong.response.set_header, "x-prisma-airs-sse-detected", "true")
            pcall(kong.response.set_header, "x-prisma-airs-sse-scan-mode", "buffered")
            pcall(kong.response.set_header, "x-prisma-airs-sse-provider", provider)
        end

        local text = reconstruct_sse_text(response_body_str, provider)

        if not text or text == "" then
            kong.log.warn("SecurePrismaAIRSHandler: SSE detected but no scannable text reconstructed; " ..
                "skipping response scan. provider=" .. provider ..
                " raw_body_len=" .. tostring(response_body_str and #response_body_str or 0))
            return
        end

        local lim = apply_scan_limit(text, config.sse_max_scan_chars, config.sse_truncation_fail_closed)
        if lim.exceeded then
            kong.log.warn("SecurePrismaAIRSHandler: SSE reconstructed text exceeds sse_max_scan_chars (" ..
                #text .. " > " .. (config.sse_max_scan_chars or 20000) .. ")")
            if config.sse_set_observability_headers then
                pcall(kong.response.set_header, "x-prisma-airs-sse-truncated", "true")
            end
        end
        if lim.blocked then
            -- Secure default: response too large to scan in full -> do not return it.
            return deny("blocked", "SSE response exceeds scannable size", "Response blocked by security policy.")
        end
        text = lim.text

        log_debug(config, "SSE reconstructed " .. #text .. " chars for AIRS scan (provider=" .. provider .. ")")

        -- Wrap into the OpenAI envelope build_prompt_payload already understands, so the
        -- shared builder is reused UNCHANGED and the text lands in contents[0].response.
        local ok_enc, wrapped = pcall(cjson.encode, { choices = { { message = { content = text } } } })
        if not ok_enc then
            kong.log.warn("SecurePrismaAIRSHandler: failed to encode reconstructed SSE text; skipping response scan.")
            return
        end
        response_body_str = wrapped
    end

    -- Standard LLM response scanning
    local payload, payload_err = build_prompt_payload(config, "response", original_request_body, response_body_str)

    if not payload then
        kong.log.warn("SecurePrismaAIRSHandler: " .. tostring(payload_err) .. " Skipping response scan.")
        return
    end

    local verdict, reason = send_scan(config, payload)

    if verdict ~= "allow" then
        return deny(verdict, reason, "Response blocked by security policy.")
    end

    log_debug(config, "Response scan allowed.")
end

-- Pure helpers exposed for the unit test harness (no Kong/ngx dependency).
SecurePrismaAIRSHandler._sse = {
    is_sse_content_type = is_sse_content_type,
    parse_sse = parse_sse,
    reconstruct_sse_text = reconstruct_sse_text,
    detect_provider = detect_provider,
    extract_openai_chat = extract_openai_chat,
    extract_openai_responses = extract_openai_responses,
    extract_anthropic_messages = extract_anthropic_messages,
    extract_prompt = extract_prompt,
    verdict_status = verdict_status,
    apply_scan_limit = apply_scan_limit,
}

-- Pure (unit-testable) claim-based profile selection helpers.
SecurePrismaAIRSHandler._profile = {
    get_claim = get_claim,
    resolve = resolve_profile,
}

return SecurePrismaAIRSHandler
