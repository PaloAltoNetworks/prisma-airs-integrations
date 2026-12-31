-- kong/plugins/prisma-airs-intercept/handler.lua

local http = require("resty.http")
local cjson = require("cjson")

local SecurePrismaAIRSHandler = {
  PRIORITY = 760,  -- Below ai-proxy (770) for AI Gateway response phase compatibility
  VERSION = "0.3.1",
}

-- A dedicated, protected function for logging errors safely.
local function log_error(reason, verdict)
  pcall(function()
    kong.log.error("SecurePrismaAIRSHandler: Blocking. Verdict: " .. tostring(verdict) .. ", Reason: " .. tostring(reason))
  end)
end

-- Debug logging helper (only logs when debug mode is enabled)
local function log_debug(config, message)
  if config and config.debug then
    pcall(function()
      kong.log.debug("SecurePrismaAIRSHandler: " .. tostring(message))
    end)
  end
end

-- No plugin can read what goes through a WebSocket connection, so this route opens none. A handshake is always a GET:
-- in every other call the Upgrade header means nothing, and is taken out.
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

-- The reply as text. A reply packed with gzip is unpacked for the scan. Returns nil if it can't be read.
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

-- The text of a reply in OpenAI's format, streamed or not. The pieces of a stream are put together, each answer (`n`)
-- on its own.
local function reply_text(body)
  local answers, order = {}, {}
  local function add(choices, field)
    for i, choice in ipairs(type(choices) == "table" and choices or {}) do
      local part = type(choice) == "table" and choice[field]
      local text = type(part) == "table" and part.content
      if type(text) == "string" then
        local number = tonumber(choice.index) or i - 1
        if not answers[number] then
          answers[number] = {}
          order[#order + 1] = number
        end
        table.insert(answers[number], text)
      end
    end
  end
  local ok, reply = pcall(cjson.decode, body)
  if ok then
    add(type(reply) == "table" and reply.choices, "message")
  else
    for data in string.gmatch(body, "data:%s*({[^\r\n]*)") do
      local readable_event, event = pcall(cjson.decode, data)
      add(readable_event and type(event) == "table" and event.choices, "delta")
    end
  end
  for i, number in ipairs(order) do order[i] = table.concat(answers[number]) end
  return table.concat(order, "\n")
end

local function perform_scan(config, scan_type, request_body, response_body)
  -- 1. Extract the prompt and response from the chat completion format.
  -- Scan the LAST user message (most recent prompt in conversation)
  local prompt_to_scan = ""
  if request_body and request_body.messages and type(request_body.messages) == "table" then
    for _, message in ipairs(request_body.messages) do
      if message.role == "user" then
        prompt_to_scan = message.content
        -- Continue iterating to get the last user message
      end
    end
  end
  log_debug(config, "Extracted prompt: " .. string.sub(prompt_to_scan, 1, 100) .. (string.len(prompt_to_scan) > 100 and "..." or ""))

  local response_to_scan = ""
  if response_body then
    response_to_scan = reply_text(response_body)
    if response_to_scan == "" then
      kong.log.warn("SecurePrismaAIRSHandler: No text in OpenAI's format found in the reply, so nothing of it was scanned.")
    end
  end

  -- Prompt must exist and not be empty -- Response phase is dependent on Access.
  if not prompt_to_scan or prompt_to_scan == "" then
    return "blocked", "Could not find a user prompt in the request payload."
  end

  -- 2. Construct the payload for Prisma AIRS.
  local content_object = {}
  if scan_type == "prompt" then
    content_object.prompt = prompt_to_scan
  else
    content_object.prompt = prompt_to_scan
    content_object.response = response_to_scan
  end

  -- Get request metadata
  local request_id = kong.request.get_header("Kong-Request-ID") or kong.ctx.shared.request_id or ngx.var.request_id
  local service_name = kong.router.get_service() and kong.router.get_service().name or "unknown"
  local route_name = kong.router.get_route() and kong.router.get_route().name or "unknown"
  
  local payload_table = {
    tr_id = request_id or "unknown",
    ai_profile = { profile_name = config.profile_name },
    contents = { content_object },
    metadata = {
      app_name = config.app_name and ("kong-" .. config.app_name) or "kong",
      app_user = service_name,
      ai_model = request_body.model or "gpt-3.5-turbo"
    }
  }

  local request_payload_json, json_err = cjson.encode(payload_table)
  if json_err then
    return "blocked", "Internal plugin error: Could not encode payload."
  end

  log_debug(config, "AIRS request payload: " .. request_payload_json)

  -- 3. Make the HTTP request.
  local httpc = http.new()
  local timeout = config.timeout_ms or 5000
  httpc:set_timeout(timeout)
  log_debug(config, "Sending scan request to AIRS API (timeout: " .. timeout .. "ms)")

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
    local ok, err_keepalive = httpc:set_keepalive()
    if not ok then kong.log.warn("could not set keepalive on failed request: ", err_keepalive) end
    return "blocked", "API call failed: " .. tostring(err)
  end

  local res_body_str = res.body
  local ok, err_keepalive = httpc:set_keepalive()
  if not ok then kong.log.warn("could not set keepalive: ", err_keepalive) end

  if res.status ~= 200 then
     local reason = "API returned non-200 status: " .. res.status
     if res_body_str and res_body_str ~= "" then reason = reason .. " Body: " .. res_body_str end
     return "blocked", reason
  end

  if not res_body_str or res_body_str == "" then
      return "blocked", "API response body was empty, despite 200 OK status."
  end

  local res_body_json, decode_err = cjson.decode(res_body_str)
  if decode_err then
    return "blocked", "Failed to decode API response JSON: " .. tostring(decode_err)
  end

  local action = res_body_json and res_body_json.action
  if not action then
    return "blocked", "'action' field not found in API response."
  end

  -- Build a detailed reason from the AIRS response fields.
  local reason_parts = { "Verdict: " .. tostring(action) }
  if res_body_json.category and res_body_json.category ~= "" then
    table.insert(reason_parts, "Category: " .. tostring(res_body_json.category))
  end
  if res_body_json.scan_id and res_body_json.scan_id ~= "" then
    table.insert(reason_parts, "Scan ID: " .. tostring(res_body_json.scan_id))
  end

  local reason = table.concat(reason_parts, ". ") .. "."
  log_debug(config, "AIRS response: " .. reason)

  return action, reason, res_body_json
end

-- ACCESS PHASE
function SecurePrismaAIRSHandler:access(config)
  kong.log.info("SecurePrismaAIRSHandler: Access phase triggered.")
  kong.service.request.enable_buffering()

  if opens_websocket() then
    log_error("A WebSocket connection was asked for, and no plugin can read what goes through it.", "blocked")
    return kong.response.exit(403, { message = "Request blocked by security policy." })
  end
  -- A packed reply can't be read, so the backend is asked for a plain one.
  kong.service.request.set_header("Accept-Encoding", "identity")

  -- Kong decodes the JSON into a Lua table automatically.
  local request_body, err = kong.request.get_body()
  if err or not request_body then
    log_error("Could not get request body: " .. tostring(err), "blocked")
    return kong.response.exit(400, { message = "Invalid or unreadable request body." })
  end

  local verdict, reason, airs_response = perform_scan(config, "prompt", request_body)

  if verdict ~= "allow" then
    log_error(reason, verdict)
    local response_body = {
      message = "Request blocked by security policy.",
      reason = reason,
    }
    if airs_response then
      response_body.category = airs_response.category
      response_body.scan_id = airs_response.scan_id
    end
    return kong.response.exit(403, response_body)
  end

  kong.log.info("SecurePrismaAIRSHandler: Prompt scan allowed.")
  -- Store the original request body for the response phase.
  kong.ctx.shared.request_body = request_body
end

-- RESPONSE PHASE
function SecurePrismaAIRSHandler:response(config)
  kong.log.info("SecurePrismaAIRSHandler: Response phase triggered.")

  local original_request_body = kong.ctx.shared.request_body
  local response_body_str = ngx.ctx.buffered_body

  if not response_body_str then
    kong.log.warn("SecurePrismaAIRSHandler: No response body found in response phase.")
    return
  end

  if not original_request_body then
    kong.log.warn("SecurePrismaAIRSHandler: Original request context not found. Skipping response scan.")
    return
  end

  response_body_str = readable(response_body_str)
  if not response_body_str then
    log_error("The reply is packed in a way that can't be read here, so it can't be scanned.", "blocked")
    kong.response.clear_header("Content-Encoding")
    return kong.response.exit(403, { message = "Response blocked by security policy." })
  end

  -- Pass the original request body and the new response body for scanning.
  local verdict, reason, airs_response = perform_scan(config, "response", original_request_body, response_body_str)

  if verdict ~= "allow" then
    log_error(reason, verdict)
    local response_body = {
      message = "Response blocked by security policy.",
      reason = reason,
    }
    if airs_response then
      response_body.category = airs_response.category
      response_body.scan_id = airs_response.scan_id
    end
    kong.response.clear_header("Content-Encoding")
    return kong.response.exit(403, response_body)
  else
    kong.log.info("SecurePrismaAIRSHandler: Response scan in response phase was allowed.")
  end
end

-- Return the plugin definition.
return SecurePrismaAIRSHandler
