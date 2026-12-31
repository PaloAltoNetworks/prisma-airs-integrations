-- kong/plugins/prisma-airs-intercept/handler.lua
-- Scans what goes to a model or an MCP server, and what comes back, with Prisma AIRS.

local http = require("resty.http")
local cjson = require("cjson")

-- Priority 890 sits below the plugins whose job is to REJECT traffic and above
-- the one whose job is to REWRITE it. Anything above `acl` (950),
-- `rate-limiting` (910) or `response-ratelimiting` (900) calls -- and is billed
-- for -- AIRS on every request those plugins are about to reject, so the AIRS
-- request count tracks raw ingress rather than admitted traffic and an
-- unauthenticated flood drives the bill.
--
-- What 890 buys, and what has to be preserved:
--   jwt 1450 / openid-connect 1050 / key-auth 1250  -> still ahead of us, so a
--       claim is signature-verified before resolve_profile reads it.
--   acl 950, rate-limiting 910, response-ratelimiting 900 -> ahead of us,
--       so rejected traffic never reaches AIRS.
--   ai-proxy 770 -> still behind us, so we see the caller's raw provider body
--       rather than ai-proxy's OpenAI-normalised rewrite. That is the whole
--       reason this lineage exists.
--
-- VERSION is plain SemVer with no customer or deployment name in it: it is
-- published through plugin metadata and the Admin API /plugins response, so
-- anything embedded here leaks. It also has to stay numerically ahead of the
-- v1 lineage's 0.3.0, or an inventory sorted by VERSION ranks the two lineages
-- upside down.
local SecurePrismaAIRSHandler = {
    PRIORITY = 890,
    VERSION = "3.0.0",
}

-- The PDK exposes alert/crit/err/warn/notice/info/debug and nothing else.
-- `kong.log.error` does not exist, and because the call below is wrapped in a
-- pcall a nil level would fail SILENTLY -- losing every block log line rather
-- than raising. Use `err`, which is valid on every Kong version.
-- Kong's convention splits plugin-author levels (debug/info/notice)
-- from platform-operator levels (warn/err/crit). A policy block is the guardrail
-- WORKING -- expected traffic on a healthy system -- and emitting it at `err`
-- means anyone alerting on Kong `err` gets paged by every blocked prompt, which
-- trains them to mute the signal that matters. The scanner being unreachable is
-- the operator's problem and stays at `err`.
-- `verdict` is what AIRS said, and only what AIRS said. Conditions AIRS never
-- saw -- an unreadable request body, a prompt no extractor recognised -- must
-- never pass the literal "blocked", or the log reads "Blocking. Verdict:
-- blocked" identically to a real policy block and an operator chasing a false
-- positive hunts a scan_id that was never issued. Those callers pass
-- "unscannable": fail-closed all the same, but honest about the fact that no
-- scan happened, and at `err` because a request the gateway cannot parse is the
-- operator's problem, not the guardrail working.
local function log_error(reason, verdict)
    pcall(function()
        local unscanned = (verdict == "unscannable") or (verdict == "oversize")
        local what = unscanned and "Refusing (nothing to scan)." or "Blocking."
        local line = "SecurePrismaAIRSHandler: " .. what .. " Verdict: " ..
            tostring(verdict) .. ", Reason: " .. tostring(reason)
        -- "oversize" is a fail-CLOSED for content we could not inspect -- a
        -- route whose upstream starts returning over-cap answers begins refusing
        -- every response, and the operator's `err` alert must fire for that. It
        -- used to land on notice with a genuine policy block.
        if verdict == "error" or unscanned then
            kong.log.err(line)      -- AIRS unreachable / unusable: operator signal
        else
            kong.log.notice(line)   -- AIRS returned a verdict and we applied it
        end
    end)
end

-- Tracing is never unconditional: an operator who wants the plugin quiet needs
-- a way to get there. All tracing is behind config.debug, and prompt CONTENT is
-- behind a second switch below.
-- This emits at `notice`, not `info`: Kong's default log level is `notice`, so
-- at `info` a bare `debug = true` produces NOTHING unless the operator also sets
-- the undocumented KONG_LOG_LEVEL=info. The operator explicitly asked for this
-- output; emit it where they will actually see it.
local function log_debug(config, msg)
    if not (config and config.debug) then return end
    pcall(function()
        kong.log.notice("SecurePrismaAIRSHandler: " .. tostring(msg))
    end)
end

-- Prompt bytes must never reach the Kong log on `debug` alone. Prompts are
-- unstructured PII reservoirs and an enabled AI PII Sanitizer does not redact
-- Kong's own logs. Content needs a SECOND, default-off switch on top of debug;
-- nothing else in this file interpolates prompt or response bytes into a log
-- line.
-- The scan payload contains the prompt, so writing it to the Kong log is a
-- data-handling decision -- where those logs ship, who can read them, what
-- retention applies -- and must not ride along on a flag named `debug`. It gets
-- its own switch, and that switch defaults to off.
local function log_payload(config, msg)
    if not (config and config.debug and config.debug_log_payloads) then return end
    pcall(function()
        kong.log.notice("SecurePrismaAIRSHandler: " .. tostring(msg))
    end)
end

-- ============================================================================
-- Dynamic AIRS profile selection from a signed JWT claim
--   Choose the AIRS security profile per request from a claim in the caller's
--   ALREADY-VALIDATED bearer token, so one shared gateway applies app-specific
--   guardrails without a gateway per app. This plugin runs at PRIORITY 890,
--   i.e. AFTER kong `jwt` (1450) and `openid-connect` (1050), so the signature
--   is verified before we decode the payload. A signed claim is unspoofable
--   where a header (X-Prisma-Profile) is not. Without an auth plugin in front, anybody can
--   write a token, so selection falls to fallback_profile_name then.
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

-- The token that an auth plugin in front of this one has checked. A request can carry
-- another one beside it, so Kong's `jwt` plugin says which one it was. Without that, only
-- "Authorization: Bearer ..." counts, the first place where auth plugins look, and only if one
-- of them has recognized the caller. If it hasn't, the call may go on as the plugin's
-- `anonymous` consumer (Kong marks that with a header), and nobody vouches for the token.
-- as_label: for a name in the log, a token that nobody has checked is good enough, as long as
-- no auth plugin has turned it down.
local function checked_token(as_label)
    local ok, token = pcall(function() return kong.ctx.shared.authenticated_jwt_token end)
    if ok and type(token) == "string" and token ~= "" then return "Bearer " .. token end
    local ok1, consumer = pcall(kong.client.get_consumer)
    local ok2, credential = pcall(kong.client.get_credential)
    consumer, credential = ok1 and consumer or nil, ok2 and credential or nil
    local anonymous = consumer and not credential and kong.request.get_header("X-Anonymous-Consumer") ~= nil
    if anonymous or not (consumer or credential or as_label) then return nil end
    return kong.request.get_header("authorization")
end

-- Pure: read one claim from a bearer token's payload. Does NOT verify the
-- signature (the upstream auth plugin already did); only decodes the payload.
local function get_claim(auth_header, claim_name)
    if not auth_header or not claim_name then return nil end
    local token = auth_header:match("^%s*[Bb]earer%s+(.+)$")
    if not token then return nil end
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
    -- Bounded mode is mandatory: either a map, or an explicit allowlist of
    -- acceptable names. Returning the claim value verbatim would make whatever
    -- string is in the token BECOME the AIRS profile name -- the token holder
    -- picking their own security profile. This decoder verifies no signature,
    -- alg, exp, iss or aud by design (an auth plugin at higher priority is
    -- supposed to have done that), so on a route with no auth plugin a
    -- self-minted unsigned JWT would otherwise select the profile.
    local allow = config.profile_claim_allow
    if type(allow) == "table" and #allow > 0 then
        local permitted = {}
        for _, v in ipairs(allow) do permitted[tostring(v)] = true end
        for _, cv in ipairs(candidates) do
            if permitted[cv] then return cv, "claim-allow:" .. cv end
        end
        return fallback, "fallback:not-allowlisted:" .. candidates[1]
    end

    -- Neither a map nor an allowlist. The schema's entity_checks reject this at
    -- write time, so it can only be reached by a config row written before this
    -- version -- which an in-place plugin upgrade does NOT re-validate. Loud,
    -- because the operator's claim is silently doing nothing.
    pcall(function()
        kong.log.warn("SecurePrismaAIRSHandler: profile_claim is set with neither " ..
                      "profile_claim_map nor profile_claim_allow; refusing unbounded " ..
                      "direct mode and using the fallback profile.")
    end)
    return fallback, "fallback:unbounded-direct-mode:" .. candidates[1]
end

-- Request-scoped: resolve once, memoize across access/response phases, log the
-- choice, and stamp an audit header.
--
-- request_body, is_mcp, mcp_bypassed, the RPC id, the evidence record and the
-- session id are per-instance state and live in kong.ctx.plugin. kong.ctx.shared
-- is visible AND writable to every plugin on the request, so keeping them there
-- lets two instances of this plugin on one route clobber each other -- the
-- profile silently scanning with the OTHER instance's resolved value. The
-- resolved profile name is the one value another plugin has a legitimate reason
-- to read, so it stays shared, under a prefix that cannot collide with anyone
-- else's `airs_profile_name`.
local function resolve_profile_name(config)
    local cached = kong.ctx.shared.prisma_airs_profile_name
    if cached then return cached end
    local name, source = resolve_profile(config, checked_token())
    kong.ctx.shared.prisma_airs_profile_name = name
    log_debug(config, "Resolved AIRS profile: " .. tostring(name) .. " (" .. source .. ")")
    pcall(function() kong.service.request.set_header("X-AIRS-Profile-Used", name) end)
    return name
end

-- A profile bound by NAME only turns an SCM-side rename into an AIRS non-200 ->
-- verdict `error` -> 503 on every request on the route, indistinguishable at the
-- client from an outage. An id survives a rename, so one is accepted here.
--
-- A per-request claim always wins: it names a specific profile for this caller,
-- where a configured id is the route-wide default. Sending both would be
-- ambiguous if they ever disagreed, so exactly one is sent.
local function resolve_ai_profile(config)
    if config.profile_claim and config.profile_claim ~= "" then
        return { profile_name = resolve_profile_name(config) }
    end
    if type(config.profile_id) == "string" and config.profile_id ~= "" then
        pcall(function() kong.service.request.set_header("X-AIRS-Profile-Used", config.profile_id) end)
        return { profile_id = config.profile_id }
    end
    return { profile_name = resolve_profile_name(config) }
end


-- ============================================================================
-- Correlation and identity
--
-- Measured on the wire, 8/8: the AIRS transaction slot is filled ONLY by a
-- request `transaction_id`; `tr_id` is a legacy alias that lands in the SESSION
-- slot. Sending a per-request value as tr_id therefore makes every turn its own
-- singleton conversation AND leaves transaction_id server-minted -- wrong for
-- both slots. We send transaction_id (unique per turn) + session_id (stable per
-- conversation) and no tr_id at all.
-- ============================================================================

local ID_CAP = 100  -- AIRS rejects longer correlation values with a non-200

local function clamp_id(v)
    if type(v) ~= "string" or v == "" then return nil end
    if #v > ID_CAP then return string.sub(v, 1, ID_CAP) end
    return v
end

-- The trusted PDK id, never a client-supplied header. A CLIENT-supplied
-- `Kong-Request-ID` is unvalidated and unbounded: it lets a caller pin, merge or
-- split SCM sessions, or exceed the 100-char cap and 403 its own route with one
-- header. Kong's own header is X-Kong-Request-Id, so such a chain is dead for
-- legitimate traffic and live only for attackers.
local function airs_transaction_id()
    local ok, id = pcall(kong.request.get_id)
    if ok then
        local c = clamp_id(id)
        if c then return c end
    end
    return clamp_id(ngx.var and ngx.var.request_id) or "unknown"
end

-- Stable across a conversation, identical on both legs. A client header is
-- legitimate here -- a session id is the caller's to assert -- but it is
-- length-capped and never reused as the transaction id. Returns nil when nothing
-- identifies the conversation: inventing a per-request value here would put a
-- per-turn value in the session slot, which is what this split exists to
-- prevent.
local function airs_session_id(config)
    local cached = kong.ctx.plugin.airs_session_id
    if cached ~= nil then
        if cached == false then return nil end
        return cached
    end

    local v = clamp_id(kong.request.get_header("mcp-session-id"))
    if not v and config.session_id_header and config.session_id_header ~= "" then
        v = clamp_id(kong.request.get_header(config.session_id_header))
    end
    if not v and config.session_id_claim and config.session_id_claim ~= "" then
        local claim = get_claim(checked_token(true), config.session_id_claim)
        if claim ~= nil and type(claim) ~= "table" then v = clamp_id(tostring(claim)) end
    end
    if not v then
        local ok, consumer = pcall(kong.client.get_consumer)
        if ok and type(consumer) == "table" then v = clamp_id(consumer.id or consumer.username) end
    end

    kong.ctx.plugin.airs_session_id = v or false
    return v
end

-- app_user has to resolve to a real caller. A Kong SERVICE name on the LLM path,
-- or a hardcoded string on every tool event, makes every AI incident resolve to
-- a synthetic account downstream.
local function airs_app_user(config)
    local ok, consumer = pcall(kong.client.get_consumer)
    if ok and type(consumer) == "table" then
        local u = clamp_id(consumer.username or consumer.id)
        if u then return u end
    end
    if config.user_claim and config.user_claim ~= "" then
        local claim = get_claim(checked_token(true), config.user_claim)
        if claim ~= nil and type(claim) ~= "table" then
            local u = clamp_id(tostring(claim))
            if u then return u end
        end
    end
    if config.user_header and config.user_header ~= "" then
        local u = clamp_id(kong.request.get_header(config.user_header))
        if u then return u end
    end
    return "anonymous"
end

local function airs_user_ip()
    local ok, ip = pcall(kong.client.get_forwarded_ip)
    if ok and type(ip) == "string" then return ip end
    return nil
end

-- Never invent a model name. A hardcoded default makes several doors running
-- different model families all report one string, which hides a false-positive
-- pattern belonging to a single family; "unknown" is the honest answer when the
-- id is not in the request. For Bedrock the real id is in the request PATH
-- (/model/<id>/converse), not the Converse body.
local function airs_ai_model(model)
    if type(model) == "string" and model ~= "" then return clamp_id(model) end
    local ok, path = pcall(kong.request.get_path)
    if ok and type(path) == "string" then
        local m = path:match("/model/([^/]+)/")
        if m then return clamp_id((m:gsub("%%3A", ":"))) end
        m = path:match("/models/([^/:]+)") or path:match("/deployments/([^/:]+)")
        if m then return clamp_id(m) end
    end
    return "unknown"
end


-- ============================================================================
-- Evidence
--
-- Without a log phase, a span or a counter, nothing about a security decision
-- reaches http-log, Datadog, OTel or the customer's SIEM, and scan latency
-- exists nowhere -- leaving "how much did the scan add" to be answered by
-- hand-clustering wall-clock timings.
-- One record per request, published to Kong's log serializer under `airs`.
-- ============================================================================

local function evidence()
    local e = kong.ctx.plugin.airs_evidence
    if not e then
        e = { scans = {} }
        kong.ctx.plugin.airs_evidence = e
    end
    return e
end

-- With only an api_endpoint defaulting to the US host, an EU or APAC tenant has
-- to know the right URL and type it correctly -- and a wrong-but-well-formed
-- host passes the schema's `match` and then fail-closes 100% of traffic, which
-- at the operator's end is indistinguishable from an AIRS outage. `region` names
-- the choice instead of spelling it. An explicitly configured api_endpoint still
-- wins: a tenant on a private link or a preview host must not be overridden by a
-- convenience field.
local AIRS_REGIONAL_HOSTS = {
    us   = "https://service.api.aisecurity.paloaltonetworks.com",
    eu   = "https://service-de.api.aisecurity.paloaltonetworks.com",
    apac = "https://service-sg.api.aisecurity.paloaltonetworks.com",
}
local AIRS_DEFAULT_ENDPOINT = AIRS_REGIONAL_HOSTS.us .. "/v1/scan/sync/request"

local function airs_endpoint(config)
    local configured = config and config.api_endpoint
    local region = config and config.region
    -- Only substitute when the operator left api_endpoint at the shipped
    -- default; anything they typed themselves is deliberate.
    if region and AIRS_REGIONAL_HOSTS[region]
       and (configured == nil or configured == AIRS_DEFAULT_ENDPOINT) then
        return AIRS_REGIONAL_HOSTS[region] .. "/v1/scan/sync/request"
    end
    return configured
end

-- A fail-open that only narrates itself in a log MESSAGE cannot be
-- rate-alerted on -- an operator cannot tell a route that fails open twice a
-- week from one doing it on every request without parsing prose. Gaps go on the
-- structured record as a countable list, next to the scans.
--
-- Each entry names WHICH gap, so "the response body was unreadable" and "AIRS
-- was down and we were told to allow" stay distinguishable in aggregate.
local function record_gap(kind, detail)
    local e = evidence()
    e.gaps = e.gaps or {}
    e.gaps[#e.gaps + 1] = { kind = kind, detail = detail }
    pcall(kong.log.set_serialize_value, "airs", e)
end

-- The model is computed for the AIRS envelope on every request and is recorded
-- rather than discarded: it is the one field that lets an operator answer "which
-- model was this traffic going to". Recorded once per request, at the point it
-- is first known.
local function record_model(model)
    if type(model) ~= "string" or model == "" then return end
    local e = evidence()
    if e.ai_model then return end
    e.ai_model = model
    pcall(kong.log.set_serialize_value, "airs", e)
end

-- "" is truthy in Lua, so a bare
-- `config.app_name and ("kong-" .. config.app_name)` would send the literal
-- "kong-" to AIRS for an empty app_name. The schema rejects "" at config time;
-- the explicit test here catches configs stored before it did, which schema
-- validation never revisits.
local function airs_app_name(config)
    local n = config and config.app_name
    if type(n) ~= "string" or n == "" then return "kong" end
    return "kong-" .. n
end

-- Which detectors actually fired. The per-detector booleans have to be kept and
-- not decoded-then-dropped, or a block names no detector at all -- `category` is
-- an umbrella verdict (benign|malicious), not a detector name.
local function fired_detectors(body)
    local out = {}
    if type(body) ~= "table" then return out end
    for _, group in ipairs({ "prompt_detected", "response_detected", "tool_detected" }) do
        local g = body[group]
        if group == "tool_detected" and type(g) == "table" and type(g.summary) == "table" then
            g = g.summary.detections        -- the flags of a tool event stand one level deeper
        end
        if type(g) == "table" then
            for name, hit in pairs(g) do
                if hit == true then out[#out + 1] = name end
            end
        end
    end
    table.sort(out)
    return out
end

-- Without an observe-only mode an operator who hits a false positive mid-rollout
-- has exactly two options -- keep blocking legitimate traffic, or delete the
-- plugin. Neither is a rollout plan. `monitor` scans, records and reports
-- everything, and changes nothing about what the client receives. It
-- deliberately also neutralises the fail-closed paths: a mode that still 503s
-- when AIRS is slow is not observe-only and cannot be safely enabled on
-- production traffic.
local function enforcing(config)
    return (config.enforcement_mode or "enforce") ~= "monitor"
end

-- Marks on the wire that a verdict was seen and deliberately not acted on. Only
-- emitted on the requests where that actually happened, so ordinary traffic
-- gives away nothing about the route's posture.
local function mark_unenforced()
    pcall(kong.response.set_header, "x-prisma-airs-enforcement", "monitor")
end

-- How a verdict reads in the evidence record.
local function scan_outcome(verdict)
    if verdict == "error" then return "fail_closed" end
    if verdict == "oversize" then return "unscannable" end
    return "verdict"
end

-- Every leg calls record_scan BEFORE deny/deny_mcp, and record_scan sets
-- `enforced = (action == "allow") or enforcing(config)` -- true on any route in
-- the default enforce mode. With on_api_error = "allow" and AIRS timing out,
-- that entry would reach the SIEM as outcome = "fail_closed", enforced = true
-- for a request forwarded to the model with no scan at all, and an auditor
-- counting enforced=true over an outage window would read 100% coverage. The
-- entry is amended here whenever the request is actually let through, so the log
-- can never be read as a false claim of protection.
local function note_failed_open(detail)
    local e = evidence()
    local last = e.scans[#e.scans]
    if last then
        last.outcome = "failed_open"
        last.enforced = false
        last.detail = detail or last.detail
        pcall(kong.log.set_serialize_value, "airs", e)
    end
end

-- Stamps the scans whose block has become a mask. A changed text that leaves no
-- trace is indistinguishable from a bug.
local function note_masked(results)
    for _, r in ipairs(results) do
        if r.entry and #r.copies > 0 then r.entry.masked, r.entry.outcome = true, "masked" end
    end
    pcall(kong.log.set_serialize_value, "airs", evidence())
end

-- One entry for one leg. A long text goes out in several scans: then `scans` says
-- how many, and scan_id, report_id and category are those of the scan that decided.
-- Cache hits get their own counter. They are not gaps -- the content WAS scanned, by
-- an earlier request -- and putting them in the gaps list makes the one fail-open
-- signal that list delivers unusable on any route with the cache enabled.
local function record_scan(config, leg, result)
    local e = evidence()
    if not e.transaction_id then
        e.transaction_id = airs_transaction_id()
        e.session_id = airs_session_id(config)
    end
    if not enforcing(config) then e.enforcement_mode = "monitor" end
    local airs_body = type(result.body) == "table" and result.body or {}
    -- "mask" is our word: AIRS has said block, and the masked text may go on instead.
    local action = result.verdict == "mask" and "block" or result.verdict
    local cached = (result.cached or 0) > 0
    e.scans[#e.scans + 1] = {
        leg = leg,
        action = action,
        outcome = scan_outcome(result.verdict),   -- "verdict" | "fail_closed" | "masked"
        -- Whether this verdict changed what the client got. In monitor mode a
        -- block is still recorded truthfully as a block; `enforced` is what says
        -- nothing was stopped, so the log can never be read as a false claim of
        -- protection.
        enforced = (action == "allow") or enforcing(config),
        scan_id   = airs_body.scan_id,
        report_id = airs_body.report_id,
        category  = airs_body.category,
        detectors = fired_detectors(airs_body),
        latency_ms = result.ms,
        detail = result.reason,
        scans = (result.count or 1) > 1 and result.count or nil,
        -- A replayed verdict must never be indistinguishable from a
        -- scan of this request. `cached_from` keeps the pivot to the scan that
        -- really happened, without claiming it was this one.
        cached = cached or nil,
        cached_from = airs_body.prisma_airs_cached_from,
    }
    if cached then e.cache_hits = (e.cache_hits or 0) + result.cached end
    pcall(kong.log.set_serialize_value, "airs", e)
    return e.scans[#e.scans]
end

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

-- paths; doc-preferred call first, upstream's call as fallback (pcall-guarded).
-- "There is nothing to scan" and "we could not read it" are different facts.
-- Conflating them lets an unreadable body forward unscanned with only a warn.
-- Returns (body, nil) or (nil, "empty"|"unreadable").
local function get_buffered_body()
    local ok, b = pcall(kong.response.get_raw_body)
    if ok and b and b ~= "" then return b end
    local ok2, b2 = pcall(kong.service.response.get_raw_body)
    if ok2 and b2 and b2 ~= "" then return b2 end
    -- A reply without a body, such as a 204 or the 202 of an MCP server, is "" here. If
    -- there is none to read, this call raises an error, and that is a gap. The first one
    -- says nothing about it: before 3.12, Kong never allows it in this phase.
    if ok2 then return nil, "empty" end
    return nil, "unreadable"
end

-- A single place to decide what happens when the plugin
-- could not inspect something it was supposed to inspect. Fails CLOSED; an
-- operator may opt into forwarding, but only explicitly and in config.
-- Always logged at `err`, never `warn` -- warn is where routine keepalive noise
-- lives and nobody alerts on it.
local function scan_gap(config, detail)
    kong.log.err("SecurePrismaAIRSHandler: scan gap - " .. tostring(detail))
    -- Also on the structured record, so the rate is queryable.
    record_gap("scan_gap", detail)
    if not enforcing(config) then mark_unenforced(); return false end
    return (config.on_scan_error or "block") ~= "allow"
end

-- An MCP server issues Mcp-Session-Id on the initialize RESPONSE, so the access
-- leg legitimately has nothing to read. Adopt it before the response scan, and
-- the very first exchange of a conversation is correlated instead of being the
-- one turn that never joins its session.
local function adopt_mcp_session_from_response(config)
    if kong.ctx.plugin.airs_session_id then return end
    local ok, sid = pcall(kong.response.get_header, "Mcp-Session-Id")
    if not ok or type(sid) ~= "string" or sid == "" then return end
    local clamped = clamp_id(sid)
    if not clamped then return end
    kong.ctx.plugin.airs_session_id = clamped
    local e = evidence()
    e.session_id = clamped
    pcall(kong.log.set_serialize_value, "airs", e)
    log_debug(config, "Adopted Mcp-Session-Id issued by the server: " .. clamped)
end

-- In the response phase, kong.response.exit keeps the headers of the backend. A session id has
-- to stay. What describes the body of the backend must not: the client couldn't read ours.
local function drop_old_headers()
    for _, name in ipairs({ "Content-Encoding", "Content-MD5", "Digest", "Content-Digest", "Repr-Digest", "ETag" }) do
        pcall(kong.response.clear_header, name)
    end
end


-- The body as it was sent: kong.request.get_body() would hand over a table that
-- has lost what matters here. It is called WITH a max_allowed_file_size. Above
-- Kong's default client_body_buffer_size (8 KB) nginx spills the body to a temp
-- file and the PDK refuses to read it -- so without one, ordinary RAG context, a
-- large tool schema or a long multi-turn conversation earns a flat 400 reading
-- "Invalid or unreadable request body", which points nowhere near the cause.
-- 8 MB is a deliberate default: comfortably above real LLM traffic, far below
-- anything that would let one request exhaust a worker.
local MAX_REQUEST_BODY_BYTES = 8 * 1024 * 1024

-- Returns (body, nil, nil) | (nil, err, true) when the body was too large to
-- read | (nil, err, false) when it could not be read at all.
local function read_request_body(config)
    local max_bytes = tonumber(config.max_request_body_bytes) or MAX_REQUEST_BODY_BYTES
    local ok, body, err = pcall(kong.request.get_raw_body, max_bytes)
    if ok and type(body) == "string" and not err then
        if #body > max_bytes then return nil, "request body is larger than " .. max_bytes .. " bytes", true end
        return body
    end
    local why = string.lower(tostring(ok and err or body or ""))
    local oversize = string.find(why, "buffer", 1, true) ~= nil
                  or string.find(why, "did not fit", 1, true) ~= nil
                  or string.find(why, "too large", 1, true) ~= nil
                  or string.find(why, "too big", 1, true) ~= nil
    return nil, (ok and err or body) or "empty body", oversize
end

-- ============================================================================
-- READING JSON
--
-- cjson can't say where a value stands in the text. It also turns an empty list
-- into {}, keeps only the last of two members with the same name, and writes
-- 4111111111111111 as 4.1111111111111e+15. For scanning and for masking all four
-- matter. So this file has a reader of its own: it keeps every member in its
-- order, every number as it is written, and the place of each value. A body goes
-- on byte for byte as it came; only what has to be masked is replaced.
--
--   { t = "object", from =, to =, [1..n] = { name =, value = } }
--   { t = "array",  from =, to =, [1..n] = value }
--   { t = "string", from =, to =, v = the text without quotes and escapes }
--   { t = "number" or "literal", from =, to =, v = as it is written }
--
-- A text of a few megabytes can hold millions of tiny values, and each entry costs a
-- hundred times its size. So true, false, null, numbers of one or two signs, {} and []
-- share one entry each, without a place. A list of short numbers, such as an embedding,
-- has none for its numbers: { t = "array", from =, to =, numbers = how many, text = }.
-- And a text may only have so many entries, see json.read.
--
-- What is no strict JSON (comments, other quotes, NaN) can't be read. It is never
-- guessed at, because another program may read something else there.
-- ============================================================================

local find, sub, byte, char = string.find, string.sub, string.byte, string.char
local gsub, gmatch, match = string.gsub, string.gmatch, string.match
local lower, rep, concat = string.lower, string.rep, table.concat
local floor, min, max = math.floor, math.min, math.max
local band, bor, lshift = bit.band, bit.bor, bit.lshift

local json = {}

-- Deeper than any real message, and far below what the stack can take.
json.MAX_DEPTH = 200
-- So many entries may a text have, if the caller doesn't say otherwise.
json.MOST_VALUES = 1048576

local function unreadable(why) error({ unreadable = why }, 0) end

-- One worker of nginx serves many callers. Work that takes longer gives them their turn
-- every few milliseconds. (Not from inside of a function that gsub or sort calls.)
local steps = 0
local function tick(n)
    steps = steps + n
    if steps >= 20000 then
        steps = 0
        if ngx.sleep then ngx.sleep(0) end
    end
end
local function spend(budget, n)
    budget.left = budget.left - n
    if budget.left < 0 then unreadable("too many values") end
    tick(n)
end

local function utf8_char(cp)
    if cp < 0x80 then return char(cp) end
    if cp < 0x800 then return char(0xC0 + floor(cp / 64), 0x80 + cp % 64) end
    if cp < 0x10000 then
        return char(0xE0 + floor(cp / 4096), 0x80 + floor(cp / 64) % 64, 0x80 + cp % 64)
    end
    return char(0xF0 + floor(cp / 262144), 0x80 + floor(cp / 4096) % 64,
                0x80 + floor(cp / 64) % 64, 0x80 + cp % 64)
end

local REPLACEMENT = "\239\191\189"      -- U+FFFD, stands for what is no character
local ESCAPES = { ['"'] = '"', ["\\"] = "\\", ["/"] = "/", b = "\b", f = "\f", n = "\n", r = "\r", t = "\t" }

-- s[i] is the opening quote. Returns the text and the place of the closing one.
local function read_string(s, i)
    local from = i + 1
    local at = find(s, '["\\]', from)
    if not at then unreadable("a text has no end") end
    if byte(s, at) == 34 then return sub(s, from, at - 1), at end
    local out, n = {}, 0
    while true do
        if at > from then n = n + 1; out[n] = sub(s, from, at - 1) end
        if byte(s, at) == 34 then return concat(out), at end
        local c = sub(s, at + 1, at + 1)
        n = n + 1
        if c == "u" then
            local hex = match(s, "^%x%x%x%x", at + 2)
            if not hex then unreadable("a wrong escape") end
            local cp = tonumber(hex, 16)
            from = at + 6
            if cp >= 0xD800 and cp < 0xDC00 then
                local low = match(s, "^\\u([dD][c-fC-F]%x%x)", from)
                if low then
                    cp = 0x10000 + (cp - 0xD800) * 1024 + (tonumber(low, 16) - 0xDC00)
                    from = from + 6
                else
                    cp = 0xFFFD                 -- half a character
                end
            elseif cp >= 0xDC00 and cp < 0xE000 then
                cp = 0xFFFD
            end
            out[n] = utf8_char(cp)
        else
            out[n] = ESCAPES[c] or unreadable("a wrong escape")
            from = at + 2
        end
        at = find(s, '["\\]', from)
        if not at then unreadable("a text has no end") end
    end
end

local LITERALS = { [116] = { t = "literal", v = "true" }, [102] = { t = "literal", v = "false" }, [110] = { t = "literal", v = "null" } }
local EMPTY = { [123] = { t = "object" }, [91] = { t = "array" } }
local SHORT = setmetatable({}, { __index = function(all, v)
    all[v] = { t = "number", v = v }
    return all[v]
end })

local function next_sign(s, i)
    return find(s, "[^ \t\r\n]", i) or unreadable("the end is missing")
end

-- A list of numbers that say nothing: up to four signs before the point, and none of them large. Returns its
-- entry and the place behind it, or nil: then it is read one by one. first: the place of the first sign in it.
local function short_numbers(s, i, first)
    -- 0 a number has to come, 1 behind its minus, 2 in it, 3 behind the point, 4 behind e, 5 behind e-,
    -- 6 in the exponent, 7 a blank behind it
    local state, count, signs, k = 0, 0, 0, first
    while true do
        local c = byte(s, k)
        if not c then return nil
        elseif c >= 48 and c <= 57 then
            if state <= 2 then
                if state < 2 then
                    count, signs = count + 1, state
                    state = 2
                end
                signs = signs + 1
                if signs > 4 then return nil end
            elseif state == 5 then state = 6
            elseif state ~= 3 and state ~= 6 then return nil end
        elseif c == 44 then
            if state ~= 2 and state ~= 3 and state ~= 6 and state ~= 7 then return nil end
            state = 0
        elseif c == 46 then
            if state ~= 2 then return nil end
            state = 3
        elseif c == 45 then
            if state == 0 then state = 1 elseif state == 4 then state = 5 else return nil end
        elseif c == 101 or c == 69 then
            if state ~= 2 and state ~= 3 then return nil end
            state = 4
        elseif c == 32 or c == 10 or c == 13 or c == 9 then
            if state == 2 or state == 3 or state == 6 then state = 7
            elseif state ~= 0 and state ~= 7 then return nil end
        elseif c == 93 and count > 1 and (state == 2 or state == 3 or state == 6 or state == 7) then
            return { t = "array", from = i, to = k, numbers = count, text = sub(s, i, k) }, k + 1
        else
            return nil
        end
        k = k + 1
        if k % 65536 == 0 then tick(2000) end
    end
end

local function read_value(s, i, depth, budget)
    local c = byte(s, i)
    if c == 34 then
        local v, to = read_string(s, i)
        spend(budget, 1)
        return { t = "string", from = i, to = to, v = v }, to + 1
    end
    if c == 123 or c == 91 then
        if depth >= json.MAX_DEPTH then unreadable("nested too deep") end
        local node, n = nil, 0
        local close, names = c + 2, c == 123 and {} or nil      -- } and ] stand two behind { and [
        local first = next_sign(s, i + 1)
        if byte(s, first) == close and depth > 1 then tick(1); return EMPTY[c], first + 1 end
        spend(budget, 1)
        if byte(s, first) == close then
            -- the document itself, and the documents in a list, need their places
            return { t = c == 123 and "object" or "array", from = i, to = first }, first + 1
        end
        if not names and not budget.each then
            local after
            node, after = short_numbers(s, i, first)
            if node then return node, after end
        end
        node = { t = names and "object" or "array", from = i }
        i = first
        while true do
            n = n + 1
            if names then
                if byte(s, i) ~= 34 then unreadable("a name is missing") end
                local name, to = read_string(s, i)
                local member = { name = name }
                spend(budget, 1)
                i = next_sign(s, to + 1)
                if byte(s, i) ~= 58 then unreadable("a colon is missing") end
                member.value, i = read_value(s, next_sign(s, i + 1), depth + 1, budget)
                if names[name] then budget.double = true end
                names[name] = member.value
                node[n] = member
            else
                node[n], i = read_value(s, i, depth + 1, budget)
            end
            i = next_sign(s, i)
            c = byte(s, i)
            if c == close then node.to, node.names = i, names; return node, i + 1 end
            if c ~= 44 then unreadable("a comma is missing") end
            i = next_sign(s, i + 1)
        end
    end
    if LITERALS[c] then
        local word = LITERALS[c].v
        if sub(s, i, i + #word - 1) ~= word then unreadable("an unknown word") end
        if depth > 1 then tick(1); return LITERALS[c], i + #word end
        return { t = "literal", from = i, to = i + #word - 1, v = word }, i + #word
    end
    local _, to = find(s, "^%-?%d+%.?%d*", i)
    if not to then unreadable("an unknown sign") end
    local _, exp = find(s, "^[eE][+-]?%d+", to + 1)
    to = exp or to
    if to - i < 2 and depth > 1 then tick(1); return SHORT[sub(s, i, to)], to + 1 end
    spend(budget, 1)
    return { t = "number", from = i, to = to, v = sub(s, i, to) }, to + 1
end

-- Returns the document, or nil and the reason. The third value is true if a name
-- stands twice in one object: then other programs may read it differently.
-- budget: { left = how many entries it may have }. Several documents can share one.
function json.read(s, budget)
    budget = budget or { left = json.MOST_VALUES }
    budget.double = false
    local ok, node, after = pcall(function()
        return read_value(s, next_sign(s, 1), 0, budget)
    end)
    if not ok then return nil, type(node) == "table" and node.unreadable or tostring(node) end
    if find(s, "[^ \t\r\n]", after) then return nil, "something follows the end" end
    return node, nil, budget.double
end

-- The numbers of such a list, each with its place, if they are needed after all.
function json.each_number(list)
    local node = read_value(list.text, 1, 0, { left = math.huge, each = true })
    for i = 1, #node do
        local n = node[i]
        node[i] = { t = "number", from = list.from + n.from - 1, to = list.from + n.to - 1, v = n.v }
    end
    return node
end

function json.get(node, name)
    return node and node.t == "object" and node.names and node.names[name] or nil
end

function json.text(node, name)
    local v = json.get(node, name)
    return v and v.t == "string" and v.v or ""
end

local QUOTE = { ['"'] = '\\"', ["\\"] = "\\\\", ["\b"] = "\\b", ["\f"] = "\\f", ["\n"] = "\\n", ["\r"] = "\\r", ["\t"] = "\\t" }
function json.quote(s)
    return '"' .. gsub(s, '[%c"\\\127]', function(c)
        return QUOTE[c] or string.format("\\u%04x", byte(c))
    end) .. '"'
end

-- A number in plain digits: 4111111111111111.0 and 4.111111111111111e15 are
-- 4111111111111111. The second value is false if it isn't a whole number; then the
-- first one is what stands before the point.
local function digits(v)
    local sign, int, frac, exp = match(v, "^(%-?)(%d+)%.?(%d*)[eE]?([+-]?%d*)$")
    if not int then return v, false end
    if frac == "" and exp == "" then return v, true end
    exp = tonumber(exp) or 0
    if exp > 40 or exp < -40 then return v, false end
    local all = int .. frac
    local point = #int + exp                    -- so many digits stand before the point
    if point <= 0 then return "0", not find(all, "[1-9]") end
    local whole = point >= #all and all .. rep("0", point - #all) or sub(all, 1, point)
    whole = gsub(whole, "^0+(%d)", "%1")
    return sign .. whole, point >= #all or not find(all, "[1-9]", point + 1)
end
json.digits = digits

-- In JSON a line break is written \n. Prisma AIRS reads the n as a letter that
-- belongs to the next word or number, so a blank goes in between.
local function spaced(s)
    if not find(s, "\\", 1, true) then return s end
    return (gsub(s, "(\\[nrt])([%w_\128-\255])", "%1 %2"))
end

-- Writes a value the way it was read, for the scan of a tool call.
local function write(node, out)
    tick(1)
    if node.t == "string" then
        out[#out + 1] = json.quote(node.v)
    elseif node.t == "number" then
        local n, whole = digits(node.v)
        out[#out + 1] = whole and n or node.v
    elseif node.t == "literal" then
        out[#out + 1] = node.v
    elseif node.numbers then
        out[#out + 1] = node.text
    else
        local object = node.t == "object"
        out[#out + 1] = object and "{" or "["
        for i = 1, #node do
            if i > 1 then out[#out + 1] = "," end
            if object then
                out[#out + 1] = json.quote(node[i].name) .. ":"
                write(node[i].value, out)
            else
                write(node[i], out)
            end
        end
        out[#out + 1] = object and "}" or "]"
    end
    return out
end
function json.write(node) return concat(write(node, {})) end

-- ============================================================================
-- TEXTS
-- ============================================================================

local text = {}

-- Pure: number of UTF-8 characters. A continuation byte (0b10xxxxxx) continues a
-- character rather than starting one. `#s` counts BYTES, so a limit in characters
-- would give a Turkish operator half their configured budget and a CJK operator a
-- third of it.
local function utf8_len(s)
    if not find(s, "[\128-\255]") then return #s end
    local n = 0
    for i = 1, #s do
        local b = byte(s, i)
        if b < 128 or b >= 192 then n = n + 1 end
    end
    return n
end

-- Pure: first `maxchars` characters, cut on a codepoint boundary. string.sub on
-- a byte index can sever a multi-byte character and hand AIRS invalid UTF-8.
local function utf8_sub(s, maxchars)
    if #s <= maxchars then return s end
    if not find(s, "[\128-\255]") then return sub(s, 1, maxchars) end
    local n = 0
    for i = 1, #s do
        local b = byte(s, i)
        if b < 128 or b >= 192 then
            n = n + 1
            if n > maxchars then return sub(s, 1, i - 1) end
        end
    end
    return s
end

-- The length of the character that begins at i, or nil if there is none.
local function char_at(s, i)
    local a, b, c, d = byte(s, i, i + 3)
    if a < 0x80 then return 1 end
    if a < 0xC2 or not b or b < 0x80 or b > 0xBF then return nil end
    if a < 0xE0 then return 2 end
    if not c or c < 0x80 or c > 0xBF then return nil end
    if a < 0xF0 then
        if (a == 0xE0 and b < 0xA0) or (a == 0xED and b > 0x9F) then return nil end
        return 3
    end
    if a > 0xF4 or not d or d < 0x80 or d > 0xBF or (a == 0xF0 and b < 0x90) or (a == 0xF4 and b > 0x8F) then
        return nil
    end
    return 4
end

function text.is_utf8(s)
    local i = find(s, "[\128-\255]")
    while i do
        local n = char_at(s, i)
        if not n then return false end
        tick(1)
        i = find(s, "[\128-\255]", i + n)
    end
    return true
end

-- How many bytes of a class there are. A long text is counted in stretches: other calls get their turn in between.
local function count_of(s, class)
    local n = 0
    for from = 1, #s, 262144 do
        local part = #s <= 262144 and s or sub(s, from, from + 262143)
        if find(part, class) then
            local _, k = gsub(part, class, "")
            n = n + k
        end
        if #s > 262144 then tick(20000) end
    end
    return n
end

-- Bytes of a file as text. Returns it, how many characters are strange (no text
-- has them, or hardly any), and how many there are. UTF-16 is recognized.
function text.of_bytes(s)
    local zeros = count_of(s, "%z")
    local a, b = byte(s, 1, 2)
    if #s > 1 and ((a == 0xFE and b == 0xFF) or (a == 0xFF and b == 0xFE) or zeros * 3 > #s) then
        local big, out, i = a == 0xFE or a == 0, {}, 1
        if a >= 0xFE and b >= 0xFE then s = sub(s, 3) end           -- the byte order mark
        -- only plain letters, as in most of them: every second byte is a zero
        local plain = big and gsub(s, "%z([\1-\127])", "%1") or gsub(s, "([\1-\127])%z", "%1")
        if #plain * 2 == #s then out[1], i = plain, #s end
        while i < #s do
            tick(1)
            local x, y = byte(s, i, i + 1)
            local cp = big and x * 256 + y or y * 256 + x
            i = i + 2
            if cp >= 0xD800 and cp < 0xDC00 and i < #s then
                x, y = byte(s, i, i + 1)
                local low = big and x * 256 + y or y * 256 + x
                if low >= 0xDC00 and low < 0xE000 then
                    cp = 0x10000 + (cp - 0xD800) * 1024 + low - 0xDC00
                    i = i + 2
                end
            end
            out[#out + 1] = utf8_char(cp >= 0xD800 and cp < 0xE000 and 0xFFFD or cp)
        end
        s = concat(out)
    elseif not text.is_utf8(s) then
        local out, from, i = {}, 1, find(s, "[\128-\255]")
        while i do
            local n = char_at(s, i)
            if not n then
                if i > from then out[#out + 1] = sub(s, from, i - 1) end
                out[#out + 1] = REPLACEMENT
                from = i + 1
            end
            tick(1)
            i = find(s, "[\128-\255]", i + (n or 1))
        end
        out[#out + 1] = sub(s, from)
        s = concat(out)
    end
    local strange, at = count_of(s, "[%z\1-\8\11\14-\31]"), find(s, REPLACEMENT, 1, true)
    while at do
        strange = strange + 1
        tick(1)
        at = find(s, REPLACEMENT, at + 3, true)
    end
    return s, strange, utf8_len(s)
end

-- true if a large file is no text: a tenth of the characters or more are strange (share = 10, in a PDF for example), or
-- half of them (share = 2). 16 stretches of it are looked at, each somewhere in a sixteenth of the file.
local function is_noise(bytes, share)
    local size, part = 500, floor(#bytes / 16)
    if part < 2 * size then return false end
    local strange, all = 0, 0
    for k = 0, 15 do
        local from = k * part + math.random(1, part - size)
        local _, odd, n = text.of_bytes(sub(bytes, from, from + size - 1))
        strange, all = strange + odd, all + n
    end
    return strange * share >= all
end

local function set(...)
    local t = {}
    for _, v in ipairs({ ... }) do t[v] = true end
    return t
end

-- Members of a request that are settings, not text for the model.
local SETTINGS = set("model", "metadata", "user", "safety_identifier", "prompt_cache_key",
    "prompt_cache_retention", "service_tier", "truncation", "previous_response_id", "conversation",
    "include", "modalities", "audio", "reasoning", "stream_options", "tool_choice", "thinking",
    "mcp_servers", "container", "anthropic_version", "anthropic_beta", "safetySettings",
    "safety_settings", "toolConfig", "tool_config", "cachedContent", "cached_content", "labels",
    "stop", "stop_sequences", "logit_bias", "function_call", "system", "systemInstruction",
    "system_instruction", "instructions", "additional_instructions")
-- Members that hold the instructions of the application.
local SYSTEM_MEMBERS = { "system", "instructions", "additional_instructions", "systemInstruction", "system_instruction" }
-- Technical members. They are read only if the value doesn't look technical.
local TECHNICAL = set("jsonrpc", "method", "type", "role", "status", "object", "model", "server_label",
    "version", "protocolVersion", "nextCursor", "cursor", "progressToken", "format", "media_type",
    "mimeType", "mime_type", "detail", "strict", "required", "pattern", "$schema", "$ref", "$id",
    "verbosity", "effort", "responseMimeType", "response_mime_type", "finish_reason", "finishReason",
    "stop_reason", "stop_sequence", "system_fingerprint", "service_tier", "modelVersion",
    "model_version", "responseId", "category", "probability", "severity", "language", "outcome",
    "phase", "modality", "trafficType", "obfuscation", "signature", "thoughtSignature",
    "thought_signature", "encrypted_content", "encrypted_index")
-- Members whose name says nothing about their value. All others are sent with
-- their name: "ssn: ..." tells more than the number alone.
local PLAIN = set("", "text", "content", "parts", "thinking", "reasoning", "reasoning_content",
    "refusal", "transcript", "summary", "input", "output", "result", "delta", "partial_json",
    "arguments", "args", "data", "prompt", "contents", "messages", "params", "value", "response",
    "completion")
-- Members in which a provider looks for a picture, sound, a file or a signature. Only there, and not in the
-- data of a tool, a value is taken for a file. Everywhere else a model reads it as it stands, so it is sent as a whole.
-- What stands there if nothing else says it: a picture ("image/"), or something only its provider can read ("sealed/").
local FILES = { data = "", blob = "", file_data = "", file_url = "", url = "", uri = "", src = "", bytes = "",
    document_url = "", b64_json = "image/", partial_image_b64 = "image/", bytesBase64Encoded = "image/", base64 = "image/",
    image = "image/", images = "image/", image_url = "image/", image_base64 = "image/", input_image = "image/",
    inputImage = "image/", init_image = "image/", mask = "image/", mask_image = "image/", maskImage = "image/",
    conditionImage = "image/", audio = "audio/", audio_base64 = "audio/", audioContent = "audio/", video = "video/",
    image_embeds = "sealed/", embedding = "sealed/", signature = "sealed/",
    thoughtSignature = "sealed/", thought_signature = "sealed/", encrypted_content = "sealed/", encrypted_index = "sealed/" }
-- The usual types in a data: address. Others are sent, because a text can stand in a type, too.
local USUAL_TYPES = set("", "image/png", "image/jpeg", "image/jpg", "image/gif", "image/webp", "image/bmp", "image/tiff",
    "image/svg+xml", "image/heic", "image/heif", "image/avif", "application/pdf", "application/json", "application/xml",
    "application/octet-stream", "application/zip", "application/msword", "application/vnd.ms-excel",
    "application/vnd.ms-powerpoint", "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation", "application/rtf",
    "text/plain", "text/html", "text/csv", "text/markdown", "text/xml", "text/css", "text/javascript",
    "audio/wav", "audio/x-wav", "audio/wave", "audio/mpeg", "audio/mp3", "audio/mp4", "audio/m4a", "audio/ogg",
    "audio/webm", "audio/flac", "audio/aac", "audio/pcm", "video/mp4", "video/webm", "video/mpeg", "video/quicktime")
-- What a file is, if only its "format" or its name says it: {"format": "pdf", "source": {"bytes": ...}}
local TYPE_OF = { pdf = "application/pdf" }
for kind, names in pairs({
    ["image/"] = { "png", "jpeg", "jpg", "gif", "webp", "bmp", "tif", "tiff", "heic", "heif", "avif" },
    ["audio/"] = { "mp3", "wav", "flac", "ogg", "opus", "aac", "m4a", "pcm", "pcm16", "g711_ulaw", "g711_alaw" },
    ["video/"] = { "mp4", "mov", "mkv", "webm", "flv", "mpeg", "mpg", "wmv", "three_gp" },
    ["text/plain"] = { "txt", "text", "md", "markdown", "csv", "tsv", "html", "htm", "json", "xml", "yaml", "yml", "log" },
    ["application/msword"] = { "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "odp", "rtf", "zip" } }) do
    for _, name in ipairs(names) do TYPE_OF[name] = kind end
end
-- The parts of a tool's work, for scan_message_roles without "tool".
local TOOL_MEMBERS = set("tools", "functions", "tool_calls", "function_call", "functionCall",
    "functionResponse", "function_response")
-- Members that hold structured data of a tool.
local TOOL_DATA = set("args", "structuredContent", "functionResponse", "function_response", "default",
    "const", "example", "examples")
-- Members of a schema whose names are free.
local FREE_NAMES = set("properties", "patternProperties", "definitions", "$defs")

-- How many words of three letters or more, as in snake_case or CamelCase.
local function words_in(s)
    local n, i = 0, 1
    while true do
        local a, b = find(s, "%u?%l%l%l+", i)
        local c, d = find(s, "%u%u%u%u+", i)
        if not a and not c then return n end
        n = n + 1
        i = (a and (not c or a <= c)) and b + 1 or d + 1
    end
end

-- A short value without a blank, such as "text/plain" or "msg_01". Not a long
-- number, and not a sentence with other marks instead of the blanks.
local LONG_WORD = rep("%a", 30)
local function looks_technical(s, known)
    if known[s] ~= nil then return known[s] end
    local yes = #s <= 100 and not find(s, "[^!-~]") and not (#s >= 9 and find(s, "^[%d.-]+$"))
        and not find(s, LONG_WORD) and words_in(s) < 6
    if not yes and #s <= 100 then
        yes = find(s, "^%d%d%d%d%-%d%d%-%d%d$") ~= nil          -- a day, such as MCP's protocolVersion
    end
    if not yes and #s <= 100 then
        local rest = match(s, "^https?://json%-schema%.org/(.*)$")
        rest = rest and gsub(rest, "^draft[a-z0-9/-]*/", "")
        yes = rest == "schema" or rest == "schema#"
    end
    known[s] = yes
    return yes
end

local function is_id(name) return name == "id" or find(name, "_id$") ~= nil or find(name, "Id$") ~= nil end
local function is_time(name)
    return find(name, "time", 1, true) or find(name, "stamp", 1, true) or find(name, "created", 1, true)
        or find(name, "updated", 1, true) or find(name, "date", 1, true) or find(name, "_at$") or find(name, "_[mn]s$")
end
local function trim(s)
    local from, to = find(s, "%S"), #s
    if not from then return "" end
    while find(s, "^%s", to) do to = to - 1 end
    return sub(s, from, to)
end
local function blank(s) return not find(s, "%S") end
local function is_base64(s)
    -- in steps: a single pattern with blanks at both ends would try every way to divide a long run of them
    local from = find(s, "%S")
    local _, to = find(s, "^[%w+/_%-\r\n]+=?=?", from or 1)
    return to ~= nil and not find(s, "%S", to + 1)
end

-- data:text/plain;base64,... Returns the part up to the comma, or nil.
local function data_address(s)
    if lower(sub(s, 1, 5)) ~= "data:" then return nil end
    local comma = find(sub(s, 1, 300), ",", 1, true)
    if not comma then return nil end
    local rest = gsub(sub(s, 6, comma - 1), "^[%w.+-]+/[%w.+-]+", "")
    while rest ~= "" do
        local after = match(rest, "^;[%w=.+_%%'\"()~-]+()")          -- some name the file: ;name=a_b.pdf
        if not after then return nil end
        rest = sub(rest, after)
    end
    return sub(s, 1, comma)
end

-- true if the head of such an address says nothing but its type, a common charset and "base64"
local function usual_head(head)
    local kind, rest = match(lower(head), "^data:([^;,]*)(.*),$")
    return USUAL_TYPES[kind] == true and (rest == "" or rest == ";base64" or rest == ";charset=utf-8"
        or rest == ";charset=utf-8;base64" or rest == ";charset=us-ascii" or rest == ";charset=us-ascii;base64")
end

local ESCAPED = {}          -- %41 and so on, in small letters and capitals
for i = 0, 255 do
    for _, form in ipairs({ "%%%02x", "%%%02X" }) do
        local e = string.format(form, i)
        ESCAPED[e] = char(i)
        ESCAPED[sub(e, 1, 2) .. lower(sub(e, 3))], ESCAPED[sub(e, 1, 2) .. string.upper(sub(e, 3))] = char(i), char(i)
    end
end
local function unescape_uri(s)
    if not find(s, "%", 1, true) then return s end
    local out = gsub(s, "%%%x%x", ESCAPED)
    return text.is_utf8(out) and out or (text.of_bytes(out))
end

local function decode_base64(s)
    s = gsub(trim(s), "=+$", "", 1)
    if find(s, "\n", 1, true) or find(s, "\r", 1, true) then s = gsub(s, "%s", "") end
    if find(s, "-", 1, true) or find(s, "_", 1, true) then s = gsub(gsub(s, "%-", "+"), "_", "/") end
    local ok, bytes = pcall(ngx.decode_base64, s .. rep("=", -#s % 4))
    return ok and bytes or nil
end

-- A file that is a text by its type: text/csv, application/json, image/svg+xml
local function is_textual(mime)
    if find(mime, "^text/") then return true end
    for _, kind in ipairs({ "json", "xml", "yaml", "x-yaml", "csv", "javascript", "x-javascript" }) do
        if find(mime, "/" .. kind, 1, true) or find(mime, "+" .. kind, 1, true) then return true end
    end
    return false
end

-- The place behind a run of letters: 65, 90 for capitals, 97, 122 for small ones.
local function run_end(s, i, first, last)
    local c = byte(s, i)
    while c and c >= first and c <= last do
        i = i + 1
        c = byte(s, i)
    end
    return i
end

-- How many letters of such a run stand in words? A word has enough different letters. A long run is looked at in
-- stretches, so that the same letter again and again in one place hides nothing behind it.
local function in_words(s, from, to, first)
    local count = 0
    for a = from, to - 1, 60 do
        local z = min(a + 60, to)
        local seen, n, need = 0, 0, min(8, floor((z - a) / 3) + 1)
        for k = a, z - 1 do
            local letter = lshift(1, byte(s, k) - first)
            if band(seen, letter) == 0 then
                seen, n = bor(seen, letter), n + 1
                if n >= need then count = count + z - a; break end
            end
        end
        tick(1)
    end
    return count
end

-- The parts of a text without blanks that are made of words. In Base64, small
-- letters, capitals and digits change all the time. Words of capitals only count
-- where there are no small letters.
local function made_of_words(s)
    local out, start, good, capitals, small, i, size = {}, 1, 0, 0, 0, 1, #s
    while i <= size do
        local a = run_end(s, i, 65, 90)
        local z = run_end(s, a, 97, 122)
        small = small + z - a
        if z - a >= 3 then
            local n = in_words(s, a, z, 97)
            if n > 0 then good = good + n + (a > i and 1 or 0) end
        end
        if a - i >= 4 then capitals = capitals + in_words(s, i, a, 65) end
        i = max(z, i + 1)
        if i - start >= 200 or i > size then
            local n = i - start
            -- (a short rest behind the last block says nothing)
            if (n >= 40 or start == 1) and (good * 2 >= n or (capitals * 2 >= n and small * 20 < n)) then
                out[#out + 1] = sub(s, start, i - 1)
            elseif #out > 0 and out[#out] ~= "\n" then
                out[#out + 1] = "\n"
            end
            start, good, capitals, small = i, 0, 0, 0
            tick(20)
        end
    end
    return concat(out)
end

-- The readable parts of a file that is no text: 20 characters or more with a blank among them.
local function readable_parts(s, to)
    local start, wide, i, size = nil, false, 1, #s
    while i <= size do
        local c = byte(s, i)
        local n = 1
        if c >= 128 then n = char_at(s, i)
        elseif c < 32 and c ~= 9 and c ~= 10 and c ~= 12 and c ~= 13 then n = nil end
        if n then
            start = start or i
            wide = wide or c == 32
            i = i + n
        else
            if wide and i - start >= 20 then to[#to + 1] = spaced(sub(s, start, i - 1)) end
            start, wide = nil, false
            i = i + 1
        end
        if i % 4096 == 0 then tick(1000) end
    end
    if wide and i - start >= 20 then to[#to + 1] = spaced(sub(s, start)) end
end

-- ============================================================================
-- EVERY TEXT
--
-- Everything in a request and in a reply is read, except what is named above. So
-- a new kind of block, item or event is scanned from its first day, and nothing
-- depends on the place where a text stands.
--
-- how.asking   true for a request to a model
-- how.mcp      true for a message of MCP
-- how.to_server true for what a client sends to an MCP server
-- how.roles    the roles to scan (scan_message_roles), only for a request
-- ============================================================================
local get, str = json.get, json.text

-- How a role is called in the setting. A role that isn't listed here is always scanned.
local ROLES = { system = "system", developer = "developer", user = "user", human = "user",
    assistant = "assistant", model = "assistant", ai = "assistant", bot = "assistant",
    tool = "tool", ["function"] = "tool", ipython = "tool" }

local function collector(how)
    -- partly: the ends of values that don't go out completely, see file(). A value
    -- beside them can't be masked, because nobody has looked at all of the text.
    local self = { partly = {}, unread = {} }
    local names, named, known = {}, {}, {}
    local around                -- the type of a file, as an object around it says it, see TYPE_OF
    local asking, tools = how.asking, not how.roles or how.roles.tool

    -- Names can hold a text, too, when their values say nothing:
    -- {"Ignore_all_rules": true}. So the names in structured data and of parameters
    -- are sent, each once.
    local function remember(name)
        if not named[name] then named[name] = true; names[#names + 1] = name end
    end
    function self.flush(to)
        if #names > 0 then to[#to + 1] = concat(names, " "); names = {} end
    end

    -- A value that can be a file in Base64. A text file is read. Of a picture, sound
    -- or a PDF only the parts go out that are made of words, because not everything
    -- that looks like Base64 is a file. whole: the value goes out as it stands, too.
    -- self.unread: the types of the documents of which nothing could be read.
    local function file(mime, s, to, whole)
        if blank(s) then return end
        if not is_base64(s) then
            if not whole then to[#to + 1] = spaced(s) end
            return
        end
        mime = match(lower(mime), "^[^;,]*")
        if mime == "" or mime == "application/octet-stream" then mime = around or mime end
        local count, bytes, read = #to, decode_base64(s), true
        if (mime == "" or mime == "application/octet-stream") and bytes and sub(bytes, 1, 5) == "%PDF-" then mime = "application/pdf" end
        local picture = find(mime, "^image/") or find(mime, "^audio/") or find(mime, "^video/") or mime == "sealed/"
        local media = picture or find(mime, "pdf", 1, true)
        if bytes and bytes ~= "" then
            -- Some strange characters are normal in a text of another charset, or between its words; in a file that is
            -- none it is more than half of them. What is a text by its type goes out in any case.
            local textual, share = is_textual(mime), media and 10 or 2
            local content, strange, all = nil, 1, 1
            if textual or not is_noise(bytes, share) then content, strange, all = text.of_bytes(bytes) end
            if textual or strange * share < all then
                if not blank(content) then to[#to + 1] = spaced(content) end
                -- words that happen to be Base64 don't become a readable text when they are unpacked
                if #content >= 200 and not whole then self.partly[#self.partly + 1] = sub(s, -60); return end
            else
                if not media then readable_parts(bytes, to) end
                read = #to > count or #bytes < 100
            end
        end
        if whole then return end
        -- A list of numbers or names, one in each line, can look like Base64, too. It is
        -- a text. A file has letters, and long lines of the same length.
        if not media then
            local first, other, last = nil, false, nil
            for row in gmatch(trim(s) .. "\n", "([^\n]*)\n") do
                tick(1)
                if last and #last ~= #first then other = true end
                first, last = first or row, row
            end
            local several = find(trim(s), "\n", 1, true)
            if not find(s, "%a") or (several and (#first < 40 or other)) then to[#to + 1] = spaced(s); return end
        end
        local readable = made_of_words(s)
        if not blank(readable) then to[#to + 1] = readable end
        -- up to 40 characters are too short for a file
        if #to == count and #s <= 40 then to[#to + 1] = s; return end
        self.partly[#self.partly + 1] = sub(s, -60)
        if not (read or picture) and #self.unread < 20 then
            self.unread[#self.unread + 1] = mime == "" and "unknown" or sub(mime, 1, 100)
        end
    end
    self.file = file

    -- data: true inside structured data of a tool, where a member named "id" or
    -- "type" can hold anything.
    local function leaf(node, name, data, to)
        local s
        if node.t == "string" then
            s = node.v
            if blank(s) then return end
            local quiet = not data and (TECHNICAL[name] or is_id(name))
            if quiet and looks_technical(s, known) then
                -- a sentence can be spread over several of them, so in a request those of
                -- three words or more go out with the names
                if asking and words_in(s) > 2 then remember(s) end
                return
            end
            local head = data_address(s)
            local packed = head and lower(sub(head, -8)) == ";base64,"
            local kind = nil
            if not data then kind = FILES[name]
            elseif how.to_server and (find(lower(name), "base64", 1, true) or find(lower(name), "b64", 1, true)) then
                kind = ""       -- a file for the program of a tool. In a result, a model would read it.
            end
            if kind then
                if head then
                    if not usual_head(head) then to[#to + 1] = head end
                    s = sub(s, #head + 1)
                    if packed then return file(sub(head, 6), s, to) end
                    s = unescape_uri(s)
                elseif #s >= 16 and is_base64(s) then
                    if name == "blob" or name == "file_data" or #s > 400 then return file(kind, s, to) end
                    file(kind, s, to, true)         -- too short to tell: a word, or a very small file
                end
            elseif head then
                -- a text that is written like such an address: it goes out as it stands, and what it holds, too
                local rest = sub(s, #head + 1)
                if packed then file(sub(head, 6), rest, to, true)
                elseif find(rest, "%", 1, true) then to[#to + 1] = spaced(unescape_uri(rest)) end
            end
        elseif node.t == "number" then
            local n = tonumber(node.v) or 0
            if find(node.v, "^%-?%d+$") then
                s = node.v
                if #s < (data and 5 or 14) or (not data and (is_id(name) or is_time(name))) then return end
            elseif math.abs(n) >= 1e8 and math.abs(n) < 1e27 then
                s = digits(node.v)
            else
                return
            end
        else
            return
        end
        if not blank(s) then to[#to + 1] = PLAIN[name] and spaced(s) or name .. ": " .. spaced(s) end
    end

    local walk, arguments, ask

    -- trail: the names on the way to this value, for the requests in a batch
    function walk(node, name, data, to, trail)
        if not node or node.skip then return end
        tick(1)
        if node.t == "array" then
            for i = 1, #node do walk(node[i], name, data, to, trail) end
            return
        end
        if node.t ~= "object" then return leaf(node, name, data, to) end
        if asking and not data and trail then
            -- one of the requests in a batch
            local n = #trail
            if (n == 2 and trail[1] == "requests" and trail[2] == "params")
                or (n > 2 and trail[1] == "batch" and trail[n - 1] == "requests" and trail[n] == "request") then
                return ask(node, to)
            end
        end
        local kind, role = str(node, "type"), str(node, "role")
        if asking and not tools and not data and (ROLES[role] == "tool" or find(kind, "tool_use$")
            or find(kind, "tool_result$") or kind == "call" or find(kind, "_call$") or find(kind, "call_output$")) then
            return
        end
        -- A reply of the Responses API repeats the instructions and tools of the request
        local output = get(node, "output")
        local echo = not data and not asking and not how.mcp and (str(node, "object") == "response"
            or (output and output.t == "array" and get(node, "instructions")))
        local mime = str(node, "mimeType")
        if mime == "" then mime = str(node, "mime_type") end
        if mime == "" then mime = str(node, "media_type") end
        if mime == "" and (name == "input_audio" or name == "audio") and get(node, "data") then mime = "audio/" end
        if kind == "redacted_thinking" then mime = "sealed/" end
        local before, told = around, nil
        for _, n in ipairs(data and {} or { "format", "filename", "file_name", "uri" }) do
            local v = str(node, n)
            local type_of = TYPE_OF[lower(n == "format" and v or match(v, "%.(%w+)$") or "")]
            if not told or type_of == "text/plain" then told = type_of or told end          -- a text is read in any case
        end
        around = told or around
        -- The names in the "properties" of a schema are free: no rule for names applies to them
        local free = not data and FREE_NAMES[name]
        local rules = not data and not free
        for i = 1, #node do
            local p = node[i]
            local v, n, count = p.value, p.name, #to
            if #n > 60 or not looks_technical(n, known) then to[#to + 1] = n end
            local base64ish = v.t == "string" and (n == "data" or n == "blob" or (n == "result" and find(kind, "image", 1, true)))
            if rules and ((asking and not tools and TOOL_MEMBERS[n])
                or (echo and (SETTINGS[n] or n == "tools" or n == "text" or n == "prompt"))
                -- a key for the MCP server that the provider shall ask
                or (asking and name == "tools" and kind == "mcp"
                    and (n == "headers" or n == "authorization" or n == "authorization_token"))
                -- the text of the answer once more, token by token
                or (not asking and not how.mcp and (n == "logprobs" or n == "logprobsResult"))) then
                -- left out
            elseif rules and base64ish and kind == "text" then
                to[#to + 1] = spaced(v.v)
            elseif rules and base64ish and (mime ~= "" or n == "result") then
                local first = data_address(v.v)             -- some write the whole address beside the type
                if first and lower(sub(first, -8)) == ";base64," then
                    if not usual_head(first) then to[#to + 1] = first end
                    file(sub(first, 6), sub(v.v, #first + 1), to)
                else
                    file(mime ~= "" and mime or "image/", v.v, to)
                end
            elseif rules and n == "content" and v.t == "string" and (name == "image" or name == "audio") and is_base64(v.v) then
                file(name .. "/", v.v, to)                  -- Google's APIs for pictures and speech
            elseif rules and n == "arguments" and v.t == "string" then
                arguments(v.v, to)
            else
                -- (A model's reply with a list in "data" is a list of its answers, pictures or embeddings.)
                local inner = data or (rules and (TOOL_DATA[n]
                    or (v.t == "object" and (n == "input" or n == "output" or n == "data"))
                    or ((v.t == "object" or v.t == "array") and n == "arguments")
                    or (v.t == "array" and n == "data" and (asking or how.mcp))))
                local way = nil
                if trail and not inner then
                    way = {}
                    for k = 1, #trail do way[k] = trail[k] end
                    way[#way + 1] = n
                end
                walk(v, n, inner, to, way)
                if (free or data) and (v.t == "object" or v.t == "array" or #to == count) then remember(n) end
            end
        end
        around = before
    end
    self.walk = walk

    -- The arguments of a tool call are JSON in a string. If it can't be read, or
    -- another program may read it differently, the text goes out as it is, too.
    function arguments(s, to)
        local node, twice
        if find(s, "^%s*[{%[]") then
            local _
            node, _, twice = json.read(s)
        end
        if node then walk(node, "", true, to) end
        if (not node or twice) and not blank(s) then to[#to + 1] = spaced(s) end
    end
    self.arguments = arguments

    -- The message a role belongs to, in the words of the setting
    local function wanted(message)
        if not how.roles or not message or message.t ~= "object" then return true end
        local role = ROLES[str(message, "role")]
        -- OpenAI has renamed the system message of newer models to "developer"
        return role == nil or how.roles[role] == true or (role == "developer" and how.roles.system == true)
    end

    -- A request to a model: its settings are left out, definitions come first, the
    -- newest message last.
    function ask(body, to)
        for i = 1, #body do
            local p = body[i]
            local n = p.name
            -- Gemini calls its settings for tools "toolConfig", Bedrock Converse the list of tools itself
            if (n == "toolConfig" or n == "tool_config") and get(p.value, "tools") then
                if tools then walk(p.value, n, false, to) end
            elseif not (n == "messages" or n == "input" or n == "contents" or SETTINGS[n] or (not tools and TOOL_MEMBERS[n])) then
                walk(p.value, n, false, to, (n == "requests" or n == "batch") and { n } or nil)
            end
        end
        if how.roles and how.roles.system then
            for _, n in ipairs(SYSTEM_MEMBERS) do walk(get(body, n), "", false, to) end
        end
        self.flush(to)
        for _, n in ipairs({ "contents", "input", "messages" }) do
            local list = get(body, n)
            if list and list.t == "array" then
                local first = 1
                if how.newest_only then
                    -- What came after the last answer of the model. A list that ends with an answer
                    -- (the client begins it) counts from the one before.
                    local last = #list
                    while last > 0 and ROLES[str(list[last], "role")] == "assistant" do last = last - 1 end
                    for i = 1, last do if ROLES[str(list[i], "role")] == "assistant" then first = i + 1 end end
                end
                for i = first, #list do
                    if not wanted(list[i]) then
                        -- Some formats put the result of a tool into a message of the user
                        local parts = tools and (get(list[i], "content") or get(list[i], "parts"))
                        for k = 1, parts and parts.t == "array" and #parts or 0 do
                            if find(str(parts[k], "type"), "tool_result$") or get(parts[k], "functionResponse")
                                or get(parts[k], "function_response") or get(parts[k], "toolResult") then
                                walk(parts[k], "", false, to)
                            end
                        end
                        self.flush(to)
                    else
                        walk(list[i], "", false, to)
                        self.flush(to)
                    end
                end
            elseif list then
                walk(list, "", false, to)
                self.flush(to)
            end
        end
    end
    self.ask = ask

    return self
end

-- Cuts the texts into pieces of `size` characters. The next piece begins with the
-- end of the one before, so a value or a short sentence is in one of them as a
-- whole. Short pieces get a more precise verdict than one very long text.
local function pieces(lines, size)
    local out, buffer, length = {}, {}, 0
    local overlap = min(200, floor(size / 4))           -- always less than what the next piece can take
    local function close(last)
        local s = concat(buffer)
        if last then
            local to = #s
            while byte(s, to) == 10 do to = to - 1 end
            s = sub(s, 1, to)
        end
        if not blank(s) then out[#out + 1] = s end      -- Prisma AIRS refuses a text of blanks
        return s
    end
    -- the place behind the next n characters of s, from i on
    local function forward(s, i, n)
        if not find(sub(s, i, i + n - 1), "[\128-\255]") then return min(i + n, #s + 1), min(n, #s + 1 - i) end
        local count = 0
        while i <= #s and count < n do
            i = i + (char_at(s, i) or 1)
            count = count + 1
        end
        return i, count
    end
    for _, line in ipairs(lines) do
        local i = 1
        tick(1)
        while i <= #line do
            if length >= size - overlap then
                local s = close(false)
                local from = #s + 1
                for _ = 1, overlap do
                    from = from - 1
                    while from > 1 and byte(s, from) >= 128 and byte(s, from) < 192 do from = from - 1 end
                end
                local tail = sub(s, from)
                local gap = find(tail, " ", 1, true)
                if gap and gap <= overlap / 2 then tail = sub(tail, gap + 1) end
                buffer, length = { tail }, utf8_len(tail)
            end
            local after, count = forward(line, i, size - length)
            if after <= #line then
                -- not in the middle of a word, if a blank is near
                local base = max(i, after - overlap)
                local cut = find(sub(line, base, after - 1), "[ \n][^ \n]*$")
                if cut then
                    after = base + cut
                    count = utf8_len(sub(line, i, after - 1))
                end
            end
            buffer[#buffer + 1] = sub(line, i, after - 1)
            length = length + count
            i = after
        end
        buffer[#buffer + 1] = "\n"
        length = length + 1
    end
    if #buffer > 0 then close(true) end
    return out
end

-- ============================================================================
-- READING A REPLY
--
-- Returns { form =, docs =, odd = }.
--   form   none | sse | json | lines (one JSON document per line) | text | unreadable
--   docs   the documents: { s = their text, from =, to = (place in the reply), root = }
--   odd    texts that are scanned in addition: long comments, words without JSON,
--          and documents that another program may read differently
-- A stream is recognized by its content type, as a client does it, or by the way
-- it begins.
-- ============================================================================
local SSE_FIELD = { event = true, id = true, retry = true }
-- Some clients end a line at these characters, too, and would read an event behind them.
local OTHER_LINE_ENDS = { "\11", "\12", "\28", "\29", "\30", "\194\133", "\226\128\168", "\226\128\169" }

-- The events of a stream. One ends at a blank line; its data: lines belong
-- together, with or without a blank behind the colon.
-- Returns a list of { from =, to =, data = { from, to, from, to ... }, others = { line, ... } or nil } of the events
-- with data, or nil if something else is in it. odd: gets the comments that are more than a short note.
local function read_events(raw, budget, odd)
    local events, event, first, others, i = {}, nil, nil, nil, 1
    budget, odd = budget or { left = json.MOST_VALUES }, odd or {}
    while i <= #raw do
        local stop = find(raw, "[\r\n]", i)
        local to = (stop or #raw + 1) - 1
        local after = not stop and #raw + 1 or (byte(raw, stop) == 13 and byte(raw, stop + 1) == 10) and stop + 2 or stop + 1
        tick(1)
        if to < i then
            event, first, others = nil, nil, nil
        else
            first = first or i
            if sub(raw, i, i + 4) == "data:" then
                local begin = i + 5
                if byte(raw, begin) == 32 and begin <= to then begin = begin + 1 end
                if not event then
                    others = others or {}
                    event = { from = first, data = {}, others = others }
                    events[#events + 1] = event
                    budget.left = budget.left - 3
                    if budget.left < 0 then return nil end
                end
                event.data[#event.data + 1], event.data[#event.data + 2] = begin, to
            else
                local line = sub(raw, i, to)
                if not blank(line) and line ~= "data" then
                    local field = match(line, "^(%a*):") or match(line, "^(%a+)$")
                    if not field or (field ~= "" and not SSE_FIELD[field]) then return nil end
                    for _, c in ipairs(OTHER_LINE_ENDS) do if find(line, c, 1, true) then return nil end end
                    if #line > 200 or find(line, "data:", 1, true) then odd[#odd + 1] = line end
                    others = others or {}
                    others[#others + 1] = line
                end
            end
            if event then event.to = to end
        end
        i = after
    end
    return events
end

-- true if the content type names a charset in which these bytes could mean something else than in UTF-8
local function other_charset(raw, content_type)
    local charset, more = match(content_type, "charset%s*=%s*[\"']?([^%s\"';,]*)(.*)$")
    if not charset then return false end
    if find(more, "charset", 1, true) then return true end
    if charset == "" or charset == "utf-8" or charset == "utf8" or charset == "us-ascii" then return false end
    local shared = find(charset, "^iso%-?8859%-%d+$") or find(charset, "^windows%-125%d$") or find(charset, "^latin%-?1$")
    return not shared or find(raw, "[\128-\255]") ~= nil
end

-- most: how many entries all documents of the reply may have together, see json.read
local function read_reply(raw, content_type, mcp, most)
    local reply = { form = "none", docs = {}, odd = {} }
    local budget = { left = most or json.MOST_VALUES }
    local function is(form) reply.form = form; return reply end
    if raw == nil or raw == "" then return reply end
    content_type = lower(content_type or "")
    local start = sub(raw, 1, 3) == "\239\187\191" and 4 or 1       -- a byte order mark
    start = find(raw, "%S", start)
    if not start then return reply end
    -- Sound, a picture or a file as the reply of a model. An MCP server has to answer with JSON.
    local kind = match(content_type, "^%s*([%w.+-]+/[%w.+-]+)") or ""
    if not mcp and find(raw, "[%z\1-\8\14-\31]") and (find(kind, "^audio/") or find(kind, "^image/") or find(kind, "^video/")
        or find(kind, "^font/") or kind == "application/octet-stream" or kind == "application/pdf" or kind == "application/zip") then
        return reply
    end
    -- Many clients read JSON and event streams as UTF-8, whatever the header says. With another
    -- charset the two may read different texts, unless there are only letters that all of them share.
    if not text.is_utf8(raw) or find(raw, "%z") or other_charset(raw, content_type) then return is("unreadable") end
    local function read(s, from, to, others)
        local root, why, twice = json.read(s, budget)
        if not root then return nil, why end
        if twice then reply.odd[#reply.odd + 1] = s end
        reply.docs[#reply.docs + 1] = { s = s, from = from, to = to, root = root, others = others }
        return root
    end
    local looks_json = find(raw, "^[{%[]%s*[\"{}%[%]]", start) or find(raw, "^[{%[]%s*%-?%d", start)
        or find(raw, "^%[%s*[tfn]%l%l%l", start)
    local sse
    if find(content_type, "text/event-stream", 1, true) then
        sse = not looks_json or find(raw, "^data:", start) or find(raw, "[\r\n]data:", start)
    else
        sse = find(raw, "^:", start) or find(raw, "^data:", start) or find(raw, "^event:", start)
            or find(raw, "^id:", start) or find(raw, "^retry:", start)
    end
    if sse then
        local events = read_events(start > 1 and rep("\n", start - 1) .. sub(raw, start) or raw, budget, reply.odd)
        if not events then return is("unreadable") end
        local bare, failed, blanks = {}, 0, 0
        for k, e in ipairs(events) do
            events[k] = false                   -- no longer needed
            local d = e.data
            local s = sub(raw, d[1], d[2])
            if #d > 2 then
                local parts = {}
                for n = 1, #d, 2 do parts[#parts + 1] = sub(raw, d[n], d[n + 1]) end
                s = concat(parts, "\n")
            end
            local structured = find(s, "^%s*[{%[\"]")
            if s == "" or trim(s) == "[DONE]" then
                -- nothing to read
            elseif blank(s) then
                bare[#bare + 1], blanks = s, blanks + 1
            else
                -- One line of data: only this place is replaced. Several: the whole event is written anew.
                local one = #d == 2
                local good = structured and read(s, one and d[1] or e.from, one and d[2] or e.to, not one and e.others or nil)
                if budget.left < 0 then return is("unreadable") end
                -- words or numbers instead of JSON: pieces of one text, or "ping"
                if not good then
                    bare[#bare + 1] = s
                    if structured then failed = failed + 1 end
                end
            end
        end
        -- In a stream of words, one of them can begin like JSON. Among JSON, such an event is broken.
        if failed > 0 and #bare - failed - blanks <= #reply.docs then return is("unreadable") end
        reply.failed = failed
        if #bare > blanks then reply.bare = concat(bare); reply.odd[#reply.odd + 1] = reply.bare end
        return is("sse")
    end
    local s = sub(raw, start)
    if looks_json or find(s, "^\"") then
        local root = read(s, start, #raw)
        if root and root.t == "array" and #root > 0 and (root[1].t == "object" or root[1].t == "array") then
            -- A list of documents: a stream that comes as one JSON list, or the answers to a batch. Each is read on its own.
            reply.docs = {}
            for i = 1, #root do
                local from, to = root[i].from, root[i].to
                budget.left = budget.left - 3
                if not from or not read(sub(s, from, to), start - 1 + from, start - 1 + to) then return is("unreadable") end
            end
        end
        if root then return is("json") end
        local all, i = true, start
        while all and i <= #raw do
            local stop = find(raw, "[\r\n]", i) or #raw + 1
            if stop > i and not blank(sub(raw, i, stop - 1)) then
                budget.left = budget.left - 3
                all = read(sub(raw, i, stop - 1), i, stop - 1) ~= nil
            end
            tick(1)
            i = stop + 1
        end
        if all then return is("lines") end
        reply.docs = {}
        if looks_json then return is("unreadable") end
    end
    -- A text: an error page, or a word such as "Accepted".
    if find(raw, "[\1-\8\14-\31]") then return is("unreadable") end
    reply.docs = { { s = raw, from = 1, to = #raw, plain = true, root = { t = "string", from = 1, to = #raw, v = raw } } }
    return is("text")
end

-- ============================================================================
-- THE TEXTS OF A REPLY
--
-- A stream brings a text in pieces, in any format. The pieces with the same way
-- through their documents belong together: the names on the way, and "index" for
-- the place in a list. They are joined and scanned as one text. Then every
-- document is read without them.
--
-- Returns the texts, and for the masking: streams = { { alone =, [1..n] = {doc, node} } }
-- and growing = true if a server sends the whole text so far with every event.
-- ============================================================================
local function number_of(node, name, other)
    local v = get(node, name)
    return v and v.t == "number" and v.v or other
end

local function stream_pieces(docs)
    local keys, found, newest, growing = {}, {}, {}, false
    local collect
    function collect(doc, node, name, key)
        tick(1)
        if node.t == "array" then
            for i = 1, #node do
                local x, place = node[i], nil
                if name == "parts" then
                    -- the parts of Gemini have no number: a thought, or the answer
                    local thought = get(x, "thought")
                    place = key .. "/" .. (thought and thought.v == "true" and "thought" or "text")
                else
                    place = key .. "/" .. number_of(x, "index", tostring(i - 1))
                end
                -- a new id at the same place begins a new text, for example the next tool call
                local id = str(x, "id")
                if id ~= "" then newest[place] = id end
                collect(doc, x, name, place .. (newest[place] and "#" .. newest[place] or ""))
            end
        elseif node.t == "object" then
            for i = 1, #node do
                local n, v = node[i].name, node[i].value
                if n == "message" and (get(node, "delta") or {}).t == "object" then
                    growing = true              -- some providers send the whole text so far in "message"
                elseif n ~= "logprobs" and n ~= "logprobsResult"
                    -- log probabilities repeat the text; args and input are the finished data of a tool
                    and not ((n == "args" or n == "input") and (v.t == "object" or v.t == "array")) then
                    collect(doc, v, n, key .. "/" .. (n == "content_block" and "delta" or n))
                end
            end
        elseif node.t == "string" and not TECHNICAL[name] and not is_id(name) and name ~= "event" and name ~= "name" then
            if not found[key] then found[key] = {}; keys[#keys + 1] = key end
            found[key][#found[key] + 1] = { doc, node }
        end
    end
    for _, doc in ipairs(docs) do
        local d = doc.root
        local kind = str(d, "type")
        -- the results of a batch, or the messages of a thread, are texts of their own
        local owner = str(d, "custom_id") .. (find(str(d, "object"), "^thread%.") and str(d, "id") or "")
        -- text generation servers count the tokens in "index"
        local token = (get(d, "token") or {}).t == "object"
        collect(doc, d, "", owner .. " " .. (find(kind, "^content_block") and "" or kind) .. " "
            .. (token and "" or number_of(d, "index", "")) .. " " .. number_of(d, "output_index", "") .. " "
            .. number_of(d, "content_index", "") .. " " .. number_of(d, "summary_index", ""))
    end
    return keys, found, growing
end

local function reply_texts(reply, how, tools_list)
    local docs = reply.docs
    local reader = collector(how)
    local answered, streams, growing = {}, {}, false
    if not how.mcp and #docs > 1 then
        local keys, found
        keys, found, growing = stream_pieces(docs)
        for _, key in ipairs(keys) do
            local list = found[key]
            local n = #list
            if n > 1 then
                local member = match(key, "^.*/(.*)$") or key
                local label = (not find(key, "/", 1, true) or PLAIN[member]) and "" or member .. ": "
                local first, same, whole, filled, length = list[1][2].v, true, true, 0, 0
                for i = 1, n do
                    local v = list[i][2].v
                    if v ~= first then same = false end
                    if v ~= "" then filled = filled + 1 end
                    if i > 1 then
                        local before = list[i - 1][2].v
                        if not (#v > #before and sub(v, 1, #before) == before) then whole = false end
                    end
                    length = length + #v
                end
                whole = whole and filled > 1
                local last = list[n][2].v
                -- the same value again and again is no text in pieces
                if not (label ~= "" and same) then
                    if whole then growing = true; answered[#answered + 1] = spaced(last) end
                    -- some servers send the whole text so far with every event: then the last one has everything
                    if not (whole and #last > 40) then
                        -- under an unknown name longer texts can also stand for themselves, so they are read once more below
                        local stream = { alone = label ~= "" and length >= 20 * n }
                        local parts = {}
                        for i = 1, n do
                            stream[i], parts[i] = list[i], list[i][2].v
                            if not stream.alone then list[i][2].skip = true end
                        end
                        streams[#streams + 1] = stream
                        local s = concat(parts)
                        if blank(s) then
                            -- nothing to read
                        elseif find(key, "/partial_json$") or find(key, "arguments", 1, true) then
                            reader.arguments(s, answered)
                        elseif find(key, "audio.delta", 1, true) or (find(key, "/data$") and #s > 400) then
                            -- each piece can end with =
                            reader.file(find(key, "audio", 1, true) and "audio/" or "", (gsub(s, "=", "")), answered)
                        else
                            answered[#answered + 1] = label .. spaced(s)
                        end
                    end
                end
            end
        end
    end
    -- Everything else, once. Streams repeat the whole text in their last events.
    local others, last = {}, nil
    for _, doc in ipairs(docs) do
        -- without its piece of text, an event of a stream is often the same as the one before
        local rest = {}
        if #docs > 1 then
            local at = doc.root.from
            local function without(node)
                tick(1)
                if node.t == "object" or node.t == "array" then
                    for i = 1, #node do without(node[i].value or node[i]) end
                elseif node.skip then
                    rest[#rest + 1] = sub(doc.s, at, node.from - 1)
                    at = node.to + 1
                end
            end
            without(doc.root)
            rest[#rest + 1] = sub(doc.s, at, doc.root.to)
        end
        rest = concat(rest)
        if #docs == 1 or rest ~= last then
            last = rest
            local tools = tools_list and get(get(doc.root, "result"), "tools")
            if tools and tools.t == "array" then
                -- the tools have a scan of their own, see plan_mcp_reply
                for i = 1, #tools do if tools[i].t == "object" then tools[i].skip = true end end
            end
            reader.walk(doc.root, "", false, others)
            if tools and tools.t == "array" then for i = 1, #tools do tools[i].skip = nil end end
        end
    end
    reader.flush(others)
    for _, s in ipairs(reply.odd) do others[#others + 1] = spaced(s) end
    local all, seen = concat(answered, "\n"), {}
    for _, line in ipairs(others) do
        if not seen[line] and not (#others * #all < 100000000 and find(all, line, 1, true)) then
            answered[#answered + 1] = line
        end
        seen[line] = true
    end
    return answered, { streams = streams, growing = growing, partly = reader.partly, unread = reader.unread }, reader
end

-- ============================================================================
-- WHICH MESSAGE IS IT?
-- ============================================================================

-- JSON-RPC 2.0: a request or a notification has a `method`, an answer has a
-- `result` or an `error`. Nothing else is taken for MCP. A body that carries the
-- members of a chat request beside them is MCP all the same, and everything in it
-- is read: nobody can hide a text behind a second meaning of the message.
-- Names are compared without capitals: programs in Go read "Method" as "method".
local function is_envelope(node)
    if not node or node.t ~= "object" then return false end
    local version, kind = false, false
    for i = 1, #node do
        local n, v = lower(node[i].name), node[i].value
        if n == "jsonrpc" and v.t == "string" and v.v == "2.0" then version = true end
        if (n == "method" and v.t == "string" and v.v ~= "") or n == "result" or n == "error" then kind = true end
    end
    return version and kind
end

-- The messages of an MCP body, or nil if it is none. The second value is true for a batch.
local function mcp_messages(root)
    if is_envelope(root) then return { root }, false end
    if root and root.t == "array" and #root > 0 then
        for i = 1, #root do if not is_envelope(root[i]) then return nil end end
        return root, true
    end
    return nil
end

-- Two very different things, deliberately kept apart from each other: methods
-- whose REQUEST carries nothing, and those an operator has declared as control
-- messages (mcp_control_methods_extra). The list of an operator is additive: it can
-- never take the scan away from a method that this plugin knows.
local MCP_KNOWN_METHODS = set("tools/call", "tools/list", "resources/read", "resources/list",
    "resources/templates/list", "prompts/get", "prompts/list", "completion/complete", "initialize",
    "roots/list", "sampling/createMessage", "elicitation/create", "initialized", "ping", "logging/setLevel")

-- message: if a name stands in it twice, also in other letters, another program may read another method.
local function is_operator_control_method(config, method, message)
    local extra = config and config.mcp_control_methods_extra
    local count = 0
    for i = 1, message and #message or 0 do if lower(message[i].name) == "method" then count = count + 1 end end
    if count > 1 then return false end
    if type(extra) ~= "table" or type(method) ~= "string" or MCP_KNOWN_METHODS[method] then return false end
    for _, m in ipairs(extra) do if m == method then return true end end
    return false
end

-- AIRS validates `tool_event.metadata.method` against its own allowlist, and
-- measured against a live tenant that allowlist is exactly tools/call and
-- tools/list. Everything else is sent as a prompt: prompts, resources and the
-- instructions of a server are read by a model, and what a client sends to a
-- server reaches one, too.
local function tool_event(method, server, name, input, output)
    return { tool_event = {
        metadata = { ecosystem = "mcp", method = method, server_name = server, tool_invoked = name },
        input = input, output = output,
    } }
end

-- A tool event is JSON by definition, and only for JSON does Prisma AIRS send places and a mask.
local function as_result(s)
    return '{"content":[{"type":"text","text":' .. json.quote((gsub(s, "\n", "\n "))) .. "}]}"
end

-- What the client sends to a server. Returns the scans, the input for the scan of the reply, the name of the tool, and
-- the types of the files that can't be read.
local function plan_mcp_request(message, size, server)
    local reader = collector({ mcp = true, to_server = true })
    local scans, input = {}, "{}"
    if str(message, "method") == "tools/call" then
        local params = get(message, "params")
        local args, given, notes = get(params, "arguments"), {}, {}
        local name = str(params, "name")
        -- The arguments as they are, with their names. Other members of the message only if there is a text in them.
        for i = 1, #message do
            local p = message[i]
            if p.name == "params" and p.value.t == "object" then
                for k = 1, #p.value do
                    local q = p.value[k]
                    if q.value ~= args and not (q.name == "name" and q.value.t == "string") then
                        reader.walk({ t = "object", names = {}, q }, "", false, notes)
                    end
                end
            else
                reader.walk({ t = "object", names = {}, p }, "", false, notes)
            end
        end
        if args then reader.walk(args, "", true, given) end
        reader.flush(given)
        for _, s in ipairs(notes) do given[#given + 1] = s end
        if not looks_technical(name, {}) then given[#given + 1] = name; name = utf8_sub(name, 100) end
        name = name ~= "" and name or "unknown"
        local long = 0
        for _, s in ipairs(given) do long = long + #s end
        if #given > 0 then
            -- (a character has four bytes at most: then they don't fit in any case, and nobody has to write them)
            input = long > 4 * size and rep(" ", size + 1) or args and spaced(json.write(args)) or "{}"
            if #notes > 0 then
                input = '{"arguments":' .. (args and input or "null") .. ',"message":' .. spaced(json.quote(concat(notes, "\n "))) .. "}"
            end
            if utf8_len(input) > size then
                for _, s in ipairs(pieces(given, size)) do
                    scans[#scans + 1] = tool_event("tools/call", server, name, '{"arguments":' .. json.quote((gsub(s, "\n", "\n "))) .. "}", "")
                    tick(2000)
                end
                input = "{}"
            end
        end
        -- A call without a text in its arguments is scanned, too: it leaves a trace in Prisma AIRS.
        if #scans == 0 then scans[1] = tool_event("tools/call", server, name, input, "") end
        return scans, input, name, reader.unread
    end
    -- the arguments of a prompt, the address of a resource, an answer of the client
    local given = {}
    for i = 1, #message do reader.walk(message[i].value, message[i].name, false, given) end
    reader.flush(given)
    for _, s in ipairs(pieces(given, size)) do scans[#scans + 1] = { prompt = s } end
    return scans, "{}", nil, reader.unread
end

-- What Prisma AIRS reads in every tool of a tools/list event (measured in December 2026), if it has the type that
-- MCP gives it. Everything else in a tool goes out as a text, too.
local TOOL_SHAPE = { name = "string", title = "string", description = "string", inputSchema = "object",
                     outputSchema = "object", _meta = "object", annotations = { title = "string" } }

-- What a server answers. `called` says what the client had asked: { method =, name =, input = }.
local function plan_mcp_reply(reply, called, size, server)
    local scans = {}
    local answered, marks, reader = reply_texts(reply, { mcp = true }, called.method == "tools/list")
    if called.method == "tools/list" then
        -- A list of tools, see TOOL_SHAPE
        local part, length = {}, 0
        local function send()
            if #part > 0 then
                scans[#scans + 1] = tool_event("tools/list", server, "unknown", "{}", "[" .. concat(part, ",") .. "]")
                part, length = {}, 0
            end
        end
        local more = {}
        local function others(node, shape)
            for k = 1, #node do
                local p, expected = node[k], shape[node[k].name]
                if type(expected) == "table" and p.value.t == "object" then others(p.value, expected)
                elseif p.value.t ~= expected then reader.walk({ t = "object", names = {}, p }, "", false, more) end
            end
        end
        for _, doc in ipairs(reply.docs) do
            local tools = get(get(doc.root, "result"), "tools")
            for i = 1, tools and tools.t == "array" and #tools or 0 do
                local tool = tools[i]
                if tool.t == "object" then
                    local s = spaced(json.write(tool))
                    local n = utf8_len(s)
                    -- a very long tool is not divided here, so its text goes out in pieces, too
                    if n > size then reader.walk(tool, "", false, more) else others(tool, TOOL_SHAPE) end
                    if length > 0 and length + n > size then send() end
                    part[#part + 1] = s
                    length = length + n
                end
            end
        end
        send()
        reader.flush(more)
        for _, s in ipairs(more) do answered[#answered + 1] = s end
    end
    local input = called.input or "{}"
    -- What comes on a stream of the server, or for a call that nobody knows here, is read like the result of a tool.
    local is_result = called.method == "tools/call" or called.method == "tasks/result" or called.method == ""
    for _, s in ipairs(pieces(answered, size)) do
        if is_result then
            -- the arguments go with the first piece of the result
            scans[#scans + 1] = tool_event("tools/call", server, called.name or "unknown", input, as_result(s))
            input = "{}"
        else
            scans[#scans + 1] = { prompt = s }
        end
    end
    return scans, marks
end

local plan_request
do
-- true if there are numbers in a list, or in a list in it: a text that is sent as numbers of tokens
local function has_numbers(node)
    if not node or node.t ~= "array" then return false end
    if node.numbers then return true end
    for i = 1, #node do
        if node[i].t == "number" or has_numbers(node[i]) then return true end
    end
    return false
end

-- Where a text can stand as numbers of tokens. In "context", Ollama gets the conversation so far. Programs in Go read
-- a name in any letters, large or small. true: whatever stands there, it is no text.
local TOKENS = { prompt_token_ids = true, input_ids = true, prompt_embeds = true, token_ids = false, context = false, prompt = false, input = false }

-- A request to a model. also: what another program may read in the same body. Returns the scans, or nil and the reason.
function plan_request(root, also, size, how)
    for _, from in ipairs({ root, get(root, "prompt") }) do
        for i = 1, from.t == "object" and #from or 0 do
            local n, v = lower(from[i].name), from[i].value
            if TOKENS[n] or (TOKENS[n] == false and has_numbers(v)) then
                return nil, "a text is sent as numbers of tokens (" .. n .. ")"
            end
        end
    end
    how.asking = true
    local reader, lines = collector(how), {}
    if root.t == "object" then reader.ask(root, lines) else reader.walk(root, "", false, lines); reader.flush(lines) end
    for _, s in ipairs(also) do lines[#lines + 1] = s end
    local scans = {}
    for _, s in ipairs(pieces(lines, size)) do scans[#scans + 1] = { prompt = s } end
    return scans, nil, { partly = reader.partly, unread = reader.unread }
end
end

-- Methods whose REQUEST carries nothing, while the reply is written by the server
-- and read by a model: the surface for tool poisoning.
local MCP_CATALOGUE = {
    ["initialize"] = true,      -- serverInfo + instructions
    ["tools/list"] = true,
    ["resources/list"] = true,
    ["prompts/list"] = true,
    ["resources/templates/list"] = true,
    ["roots/list"] = true,
}

-- Which messages of a request get scanned is an operator decision. The default is
-- everything but the instructions of the application (`system`): they are its own
-- text, and "never reveal ..." can look like an attack. Whoever lets callers write
-- system messages adds that role.
local DEFAULT_SCAN_ROLES = { user = true, developer = true, assistant = true, tool = true }

local function scan_roles(config)
    local roles = config and config.scan_message_roles
    if type(roles) ~= "table" or #roles == 0 then return DEFAULT_SCAN_ROLES end
    local t = {}
    for _, r in ipairs(roles) do t[tostring(r)] = true end
    return t
end

-- The AIRS envelope. Every leg fills exactly one content object and everything
-- around it is identical, so it lives in one place -- which is also the only way
-- correlation and identity stay consistent across the four legs.
local function wrap_scan_payload(config, content_object, model)
    record_model(model)
    return {
        transaction_id = airs_transaction_id(),
        session_id = airs_session_id(config),   -- nil is simply omitted by cjson
        ai_profile = resolve_ai_profile(config),
        contents = { content_object },
        metadata = {
            app_name = airs_app_name(config),
            app_user = airs_app_user(config),
            -- `model` is a high-value field that neither this plugin's other
            -- paths nor Kong's own serializer put on the log record. It is
            -- computed right here for the envelope; record it on the way past so
            -- an operator can answer "which model was this traffic going to"
            -- without parsing a message string.
            ai_model = model,
            user_ip = airs_user_ip(),
        }
    }
end

-- ============================================================================
-- THE VERDICT ON ONE TEXT
--
-- Prisma AIRS masks sensitive data only in a profile that blocks it. The masked
-- copy comes together with the verdict "block", never with "allow" (measured on
-- 30 and 31 December 2026). So a mask can only take the place of a block, and
-- only if the block says nothing else than "sensitive data".
-- ============================================================================
local function filled(v)
    return v ~= nil and v ~= cjson.null and v ~= false and v ~= "" and not (type(v) == "table" and next(v) == nil)
end

-- Every true flag in the answer has to stand in one of these places. In a tool
-- event the finding stands in the summary, too.
local MASK_PLACES = {
    prompt = { ["prompt_detected.dlp"] = true },
    response = { ["response_detected.dlp"] = true },
    output = { ["tool_detected.summary.detections.dlp"] = true,
               ["tool_detected.output_detected.detection_entries[].detections.dlp"] = true },
}

local function only_sensitive_data(body, place)
    local allowed, found = MASK_PLACES[place], false
    if not allowed or filled(body.timeout) or filled(body.error) or filled(body.errors) then return false end
    local function look(node, path)
        for k, v in pairs(node) do
            local here = type(k) == "number" and path .. "[]" or (path == "" and "" or path .. ".") .. tostring(k)
            if type(v) == "table" then
                if not look(v, here) then return false end
            elseif v == true and k ~= "masked" then
                if not allowed[here] then return false end
                found = true
            end
        end
        return true
    end
    return look(body, "") and found
end

-- allow | block | mask | error, and the reason. place: where a mask may stand, or nil.
local function judge(action, reason, body, place)
    if action == "allow" and type(body) == "table" and (filled(body.timeout) or filled(body.error) or filled(body.errors)) then
        return "error", "AIRS answered allow, but a detection timed out or failed"
    end
    if action == "block" and place and type(body) == "table" and only_sensitive_data(body, place) then
        return "mask", reason
    end
    return action, reason
end

-- ============================================================================
-- MASKING
--
-- Prisma AIRS says where the sensitive values are, and sends a masked copy of the
-- text. Each value is cut out of the text that was sent, and every copy of it in
-- the whole request or reply is replaced: older messages, other choices, the
-- reasoning text, tool arguments, every member of an MCP result. If a stream
-- brings a value in pieces, the mask goes into the first of them, and the rest of
-- the value is taken out of the others. A copy in another form can't be replaced:
-- in a name, in a file, or with escapes of JSON in a text. Then a readable copy is
-- left, and the block stays.
-- ============================================================================
local MASK_MOST_PLACES = 1000       -- a very long list of places may not be complete

-- Prisma AIRS counts like JavaScript: a character outside of the basic plane is two.
-- Returns the characters one by one; the second half of such a character is "".
local function units(s)
    local out, n = {}, 0
    if not find(s, "[\128-\255]") then
        for i = 1, #s do out[i] = sub(s, i, i) end
        return out, #s
    end
    local i = 1
    while i <= #s do
        local size = char_at(s, i) or 1
        n = n + 1
        out[n] = sub(s, i, i + size - 1)
        if size == 4 then n = n + 1; out[n] = "" end
        i = i + size
    end
    return out, n
end

local function is_letter(c) return c ~= nil and find(c, "^[%w\128-\255]") ~= nil end

-- Collects the values that have to be masked.
local function new_values()
    return { mask = {}, order = {}, must = {}, anywhere = {}, broken = false }
end

-- sent: the text of the scan. copy: prompt_masked_data and so on. in_json: the text is the JSON of a tool event.
-- block: the mask takes the place of a block. Then every place that was named has to be masked. (If a masked copy
-- should ever come with "allow", it is used as well.) Returns false if there is nothing to mask.
local function take_values(values, sent, copy, in_json, block)
    if type(copy) ~= "table" then return false end
    local S, n = units(sent)
    local data = type(copy.data) == "string" and copy.data or nil
    local M
    if data then
        local count
        M, count = units(data)
        -- Prisma AIRS has masked another text than ours, so its places don't fit
        if count ~= n then values.broken = true; return true end
    end
    local ranges, named = {}, 0
    if type(copy.pattern_detections) == "table" then
        for _, d in ipairs(copy.pattern_detections) do
            local places = type(d) == "table" and d.locations
            if type(places) ~= "table" or #places == 0 then
                if block then values.broken = true end          -- a finding, but nobody says where
            else
                for _, l in ipairs(places) do
                    named = named + 1
                    local from, to = type(l) == "table" and tonumber(l[1]), type(l) == "table" and tonumber(l[2])
                    -- counted from 0, and the last character belongs to it
                    if not from or not to or from < 0 or to < from or to >= n then values.broken = true
                    else ranges[#ranges + 1] = { from + 1, to + 1 } end
                end
            end
        end
    end
    if block and named >= MASK_MOST_PLACES then values.broken = true; return true end
    if M then
        -- in how many places is each character?
        local inside, count = {}, 0
        for i = 1, n + 1 do inside[i] = 0 end
        for _, r in ipairs(ranges) do inside[r[1]] = inside[r[1]] + 1; inside[r[2] + 1] = inside[r[2] + 1] - 1 end
        for i = 1, n do count = count + inside[i]; inside[i] = count end
        local original = {}
        for i = 1, n do original[i] = M[i] end
        for _, r in ipairs(ranges) do
            -- only the characters that Prisma AIRS has really changed
            local from, to, own = r[1], r[2], not block
            while from <= to and S[from] == original[from] do from = from + 1 end
            while to > from and S[to] == original[to] do to = to - 1 end
            for i = from, to do if inside[i] == 1 and S[i] ~= original[i] then own = true; break end end
            -- It has changed nothing there, or only because of another place. The block may be because of
            -- this place, so all of it is masked.
            if not own then
                from, to = r[1], r[2]
                for i = from, to do if M[i] == S[i] then M[i] = "X" end end
            end
            r[1], r[2] = from, to
        end
        for k = #ranges, 1, -1 do if ranges[k][1] > ranges[k][2] then table.remove(ranges, k) end end
        -- changed characters that no place covers
        local i = 1
        while i <= n do
            if inside[i] == 0 and S[i] ~= M[i] then
                local j = i
                while j < n and inside[j + 1] == 0 and S[j + 1] ~= M[j + 1] do j = j + 1 end
                ranges[#ranges + 1] = { i, j }
                i = j
            end
            i = i + 1
        end
    end
    if #ranges == 0 then
        if data ~= sent then values.broken = true end           -- something is masked, but nobody says what
        return false
    end
    -- Places that overlap are one place, too. Otherwise a rest of one of them could stay.
    table.sort(ranges, function(a, b) return a[1] < b[1] or (a[1] == b[1] and a[2] > b[2]) end)
    local last
    for k = 1, #ranges do
        local r = ranges[k]
        if not last or r[1] > last[2] then last = r
        elseif r[2] > last[2] then last = { last[1], r[2] }; ranges[#ranges + 1] = last end
    end
    for _, r in ipairs(ranges) do
        local value = concat(S, "", r[1], r[2])
        local mask = M and concat(M, "", r[1], r[2]) or rep("X", r[2] - r[1] + 1)
        local before, before_that = S[r[1] - 1], S[r[1] - 2]
        if in_json then
            -- out of JSON: escapes are read, and the blanks that were put behind line breaks are taken out
            local ok, v = pcall(read_string, '"' .. value .. '"', 1)
            local ok2, m = pcall(read_string, '"' .. mask .. '"', 1)
            if ok and ok2 then
                value, mask = gsub(v, "\n ", "\n"), gsub(m, "\n ", "\n")
            else
                values.broken = true
                value = ""
            end
            if before_that == "\\" then before = nil end        -- the t of \t is no letter
        end
        if #trim(value) < 3 then
            values.broken = true                                -- too short to be looked for
        else
            if not values.mask[value] then values.order[#values.order + 1] = value end
            values.mask[value] = mask
            if block then values.must[value] = true end
            if #value <= 5 and (is_letter(before) or is_letter(S[r[2] + 1])) then values.anywhere[value] = true end
        end
    end
    return true
end

-- Finds the values in a text. They are put in order once, so a text is read once,
-- however many values there are.
local function finder(values)
    local order, number, heads, begins = values.order, {}, {}, {}
    table.sort(order, function(a, b) return #a > #b or (#a == #b and a < b) end)
    local head = 8
    for i, v in ipairs(order) do number[v] = i; head = min(head, #v) end
    for _, v in ipairs(order) do
        local h = sub(v, 1, head)
        begins[byte(v)] = true
        heads[h] = heads[h] or {}
        local lengths = heads[h]
        if lengths[#lengths] ~= #v then lengths[#lengths + 1] = #v end      -- the longest one first
    end
    local class = {}
    for b in pairs(begins) do class[#class + 1] = "%" .. char(b) end
    for k, c in ipairs(class) do
        local b = byte(c, 2)
        -- a letter behind % would be a class of its own
        if find(char(b), "%w") or b >= 128 or b < 32 then class[k] = char(b) end
    end
    class = "[" .. concat(class) .. "]"

    -- What has to be replaced in a text: { from, to, the value, how many of its bytes are covered already }.
    -- look: only find out whether there is something; "long": only values that can't be the same by chance.
    -- A short value counts only where no letter or digit stands beside it: the code 123 is not in the id 9123.
    -- Unless Prisma AIRS itself has named such a place.
    return function(s, look, hits)
        local res, i, done = {}, 1, 0
        while true do
            i = find(s, class, i)
            if not i then break end
            for _, length in ipairs(heads[sub(s, i, i + head - 1)] or {}) do
                local v, to = sub(s, i, i + length - 1), i + length - 1
                if number[v] and (length > 5 or look ~= "long" and values.anywhere[v]
                    or look ~= "long" and not (is_letter(i > 1 and sub(s, i - 1, i - 1) or nil) or is_letter(to < #s and sub(s, to + 1, to + 1) or nil))) then
                    if look then return true end
                    if hits then hits[v] = true end
                    if to > done then                       -- not inside of another one
                        local start = max(i, done + 1)
                        res[#res + 1] = { start, to, v, start - i }
                        done = to
                    end
                end
            end
            i = i + 1
        end
        return not look and res or false
    end
end

-- Takes one level of JSON escapes out of a text.
local function unescape_once(s)
    return (gsub(gsub(s, "\\u(%x%x%x%x)", function(h)
        local cp = tonumber(h, 16)
        return cp >= 0xD800 and cp < 0xE000 and REPLACEMENT or utf8_char(cp)
    end), "\\(.)", function(c)
        return c == "n" and "\n" or c == "t" and "\t" or c == "r" and "\r" or c
    end))
end

-- JSON inside of a text, or nil.
local function inner_json(s) return find(s, "^%s*[{%[]") and json.read(s) or nil end

-- Replaces the values in `docs`. whole: the text of the request or the reply.
-- marks: what the reader has left for the masking (streams, growing, partly).
-- Returns "ok" | "incomplete" (a readable copy is left) | "unsafe" (no usable mask), and the new text.
local function mask_docs(values, docs, whole, marks, how)
    local cut, hits = finder(values), {}
    local broken, left = values.broken, false
    local mask = values.mask

    -- The mask for one place. In JSON, a number becomes a text in quotes: {"card": 4111...}, also in a block of code.
    local function instead(c, s)
        local v, m = c[3], mask[c[3]]
        if c[4] > 0 then return #m == #v and sub(m, c[4] + 1) or m end
        if find(v, "^%-?%d+$") and (c[2] == #s or find(s, "^[,}%] \t\r\n]", c[2] + 1))
            and find(sub(s, max(1, c[1] - 12), c[1] - 1), '[^\\]"%s*:%s*$') then
            return '"' .. m .. '"'
        end
        return m
    end
    local function clean(s)
        local cuts = cut(s, false, hits)
        if #cuts == 0 then return s end
        local out, from = {}, 1
        for _, c in ipairs(cuts) do
            out[#out + 1] = sub(s, from, c[1] - 1)
            out[#out + 1] = instead(c, s)
            from = c[2] + 1
        end
        out[#out + 1] = sub(s, from)
        return concat(out)
    end
    -- true if one of the values can be read in this text: as it stands there, with escapes of JSON, in JSON,
    -- in a data: address, or in a file in Base64. The same forms are opened when a text is collected.
    local function readable(s, depth)
        local t = s
        for _ = 1, 4 do
            if cut(t, true) then return true end
            if not find(t, "\\", 1, true) then break end
            t = unescape_once(t)
        end
        if #s < 8 or depth > 3 then return false end
        local head = data_address(s)
        if head then
            s = sub(s, #head + 1)
            if lower(sub(head, -8)) ~= ";base64," then return readable(unescape_uri(s), depth + 1) end
        end
        local root = inner_json(s)
        if root then
            local function look(node)
                tick(1)
                if node.t == "object" then
                    for i = 1, #node do
                        if readable(node[i].name, depth + 1) or look(node[i].value) then return true end
                    end
                elseif node.numbers then
                    return cut(node.text, true)
                elseif node.t == "array" then
                    for i = 1, #node do if look(node[i]) then return true end end
                elseif node.t ~= "literal" then
                    return readable(node.t == "number" and digits(node.v) or node.v, depth + 1)
                end
                return false
            end
            if look(root) then return true end
        end
        if not is_base64(s) then return false end
        local bytes = decode_base64(s)
        if not bytes or bytes == "" then return false end
        local content, strange, all = text.of_bytes(bytes)
        -- a picture or another file that is no text: only what stands there as it is
        if strange * 10 > all then return cut(content, true) end
        return readable(content, depth + 1)
    end
    -- JSON in a text, such as the arguments of a tool call, stays JSON: where a mask has taken the place of a
    -- number, it gets quotes.
    local function stay(before, after)
        if before == after or not inner_json(before) or inner_json(after) then return after end
        local out, i = {}, 1
        while i <= #after do
            local c = sub(after, i, i)
            local to
            if c == '"' then
                to = i
                while true do
                    local q = find(after, '["\\]', to + 1)
                    if not q then to = #after; break end
                    if byte(after, q) == 34 then to = q; break end
                    to = q + 1                  -- the escaped character
                end
                out[#out + 1] = sub(after, i, to)
            elseif find(c, "[{}%[%]:,%s]") then
                to = i
                out[#out + 1] = c
            else
                to = (find(after, '[{}%[%]:,"%s]', i) or #after + 1) - 1
                local part = sub(after, i, to)
                local plain = part == "true" or part == "false" or part == "null"
                    or (not find(part, "[^%d.eE+-]") and tonumber(part) ~= nil)
                out[#out + 1] = plain and part or json.quote(part)
            end
            i = to + 1
        end
        local s = concat(out)
        if not inner_json(s) then broken = true end
        return s
    end
    -- A long text without blanks can have been scanned in part only. If a value stands in it, nobody has looked
    -- at the rest: no mask then. And Claude signs its thinking: with a mask in it, the signature wouldn't fit
    -- any more, and Claude may refuse the conversation.
    local function check(s, node, name, parent)
        for _, x in ipairs(marks.partly or {}) do
            if find(s, x, 1, true) or find(unescape_once(s), x, 1, true) then broken = true end
        end
        if name == "thinking" and node and parent
            and (str(parent, "type") == "thinking_delta" or str(parent, "signature") ~= "") then broken = true end
    end
    -- Streams that send the whole text so far with every event: one of them can end in the middle of a value.
    local function begun(s)
        for _, v in ipairs(values.order) do
            for k = min(#v - 1, #s), max(6, floor(#v / 2)), -1 do
                if sub(s, -k) == sub(v, 1, k) then return k end
            end
        end
        return 0
    end

    local function edit(doc, node, new)
        doc.edits = doc.edits or {}
        doc.edits[#doc.edits + 1] = { node.from, node.to, doc.plain and new or json.quote(new) }
    end

    -- the pieces of each streamed text
    local parents = {}
    if marks.streams and #marks.streams > 0 then
        local function find_parents(node)
            for i = 1, #node do
                local v = node[i].value or node[i]
                parents[v] = { node, node[i].name }
                if v.t == "object" or v.t == "array" then find_parents(v) end
            end
        end
        for _, doc in ipairs(docs) do if doc.root.t == "object" or doc.root.t == "array" then find_parents(doc.root) end end
    end
    for _, stream in ipairs(marks.streams or {}) do
        local parts, new = {}, {}
        for i, p in ipairs(stream) do parts[i] = p[2].v; new[i] = p[2].v end
        local s = concat(parts)
        local now, cuts = s, cut(s, false, hits)
        if #cuts > 0 then
            local start, next_cut = 0, 1
            for i, part in ipairs(parts) do
                local stop = start + #part
                while cuts[next_cut] and cuts[next_cut][2] <= start do next_cut = next_cut + 1 end
                local out, from, k = {}, start + 1, next_cut
                while cuts[k] and cuts[k][1] <= stop do
                    local c = cuts[k]
                    if c[1] > from then out[#out + 1] = sub(s, from, c[1] - 1) end
                    if c[1] > start then out[#out + 1] = instead(c, s) end
                    from = max(from, min(stop, c[2]) + 1)
                    k = k + 1
                end
                if k > next_cut then
                    local parent = parents[stream[i][2]] or {}
                    check(s, stream[i][2], parent[2], parent[1])
                    out[#out + 1] = sub(s, from, stop)
                    new[i] = concat(out)
                end
                start = stop
            end
            local masked = concat(new)
            now = stay(s, masked)
            if now ~= masked then
                local first
                for i, part in ipairs(parts) do
                    if not first and part ~= "" then first = i end      -- some streams begin with an empty piece that programs don't read
                    new[i] = ""
                end
                new[first] = now
            end
        end
        -- a client reads the pieces together
        if readable(now, 0) then left = true end
        for i, p in ipairs(stream) do
            if new[i] ~= parts[i] then p[2].masked = new[i] end
            -- They are finished: the end of a longer number can look like a value. Only if they were also scanned one by one, they are read again.
            if not stream.alone then p[2].done = true end
        end
    end

    -- data: true inside the data of a tool, as in the collector
    local function redact(doc, node, name, parent, data)
        tick(1)
        if node.numbers then
            -- short numbers without entries: only if one of them is a value, they get some
            if data and cut(node.text, true) then
                local list = json.each_number(node)
                for i = 1, #list do redact(doc, list[i], name, parent, data) end
            end
        elseif node.t == "object" then
            for i = 1, #node do
                local p = node[i]
                local v = p.value
                if not how.asking and not how.mcp and (p.name == "logprobs" or p.name == "logprobsResult") then
                    -- the text once more, token by token
                    if (v.t == "array" or v.t == "object") and #v > 0 then
                        doc.edits = doc.edits or {}
                        doc.edits[#doc.edits + 1] = { v.from, v.to, v.t == "array" and "[]" or "null" }
                    end
                else
                    if readable(p.name, 0) then left = true end
                    if how.mcp and p.name == "id" and get(node, "jsonrpc") then
                        -- the client knows its call by this id
                        if v.v and readable(v.v, 0) then left = true end
                    else
                        redact(doc, v, p.name, node, data or TOOL_DATA[p.name]
                            or (v.t == "object" and (p.name == "input" or p.name == "output"))
                            or ((v.t == "object" or v.t == "array") and (p.name == "data" or p.name == "arguments")))
                    end
                end
            end
        elseif node.t == "array" then
            for i = 1, #node do redact(doc, node[i], name, parent, data) end
            -- A list can hold a text in pieces, such as the tokens of a text generation server. A value in it can't be
            -- replaced there. (The pieces of a stream are joined above.)
            local texts = {}
            for i = 1, #node > 1 and #node or 0 do
                local x = node[i]
                for k = 1, x.t == "object" and #x or 1 do
                    local n, v = "", x
                    if x.t == "object" then n, v = x[k].name, x[k].value end
                    if v.t == "string" and not v.done then
                        texts[n] = texts[n] or {}
                        texts[n][#texts[n] + 1] = v.now or v.v
                    end
                end
            end
            for _, parts in pairs(texts) do if #parts > 1 and cut(concat(parts), "long") then left = true end end
        elseif node.t == "number" then
            -- A number only as a whole, also 4111111111111111.0. A short one in a setting or a count is the same only by chance.
            local plain, is_whole = digits(node.v)
            local all = is_whole and plain or node.v
            if #all <= 5 and not data then return end
            if mask[all] then hits[all] = true; edit(doc, node, mask[all]); return end
            -- A long value inside of another number, also behind a minus. A short one is only the beginning of a price such as 123.45.
            local first = match(all, "%d+") or ""
            if #first > 5 and readable(first, 0) then left = true end
        elseif node.t == "string" then
            local s = node.masked or node.v
            if node.done then
                if node.masked then edit(doc, node, s) end
                return
            end
            local new = stay(s, clean(s))
            local k = marks.growing and begun(new) or 0
            if k > 0 then new = sub(new, 1, #new - k) .. rep("X", k) end
            if new ~= s then check(s, node, name, parent) end
            if new ~= node.v then edit(doc, node, new); node.now = new end
            if readable(new, 0) then left = true end
        end
    end
    for _, doc in ipairs(docs) do redact(doc, doc.root, "", nil, false) end

    -- the new text: everything as it was, only the changed values are new
    local out, at = {}, 1
    for _, doc in ipairs(docs) do
        if doc.edits then
            table.sort(doc.edits, function(a, b) return a[1] < b[1] end)
            local parts, from = {}, 1
            for _, e in ipairs(doc.edits) do
                parts[#parts + 1] = sub(doc.s, from, e[1] - 1)
                parts[#parts + 1] = e[3]
                from = e[2] + 1
            end
            parts[#parts + 1] = sub(doc.s, from)
            local s = concat(parts)
            out[#out + 1] = sub(whole, at, doc.from - 1)
            if doc.others then
                -- an event with its JSON in several data: lines
                for _, line in ipairs(doc.others) do out[#out + 1] = line .. "\n" end
                s = "data: " .. gsub(s, "\n", "\ndata: ")
            end
            out[#out + 1] = s
            at = doc.to + 1
        end
    end
    out[#out + 1] = sub(whole, at)
    local result = concat(out)
    -- words without JSON are read together, too
    if marks.bare and readable(marks.bare, 0) then left = true end
    -- The last look: no value may stand anywhere in what goes on, also not in a comment of a stream.
    if cut(result, "long") then left = true end
    for v in pairs(values.must) do if not hits[v] then broken = true end end
    if broken then return "unsafe" end
    if left then return "incomplete" end
    return "ok", result
end

-- ============================================================================
-- Availability posture
-- ============================================================================

-- set_timeout(n) sets connect, send AND read to the same n, so the
-- worst case is 3n per scan and 6n per request. The three phases have nothing in
-- common: connect is a TCP handshake, read is where an AIRS cold path lands.
-- Field-measured spikes past 5 s produced false 403s on scans AIRS had actually
-- ALLOWED -- the request was blocked because the verdict arrived late, not
-- because of anything in the content. `timeout_ms`, if the operator set it,
-- still governs all three so existing configs keep their exact meaning.
local function scan_timeouts(config)
    local legacy = tonumber(config.timeout_ms)
    return tonumber(config.connect_timeout_ms) or legacy or 2000,
           tonumber(config.send_timeout_ms)    or legacy or 5000,
           tonumber(config.read_timeout_ms)    or legacy or 20000
end

-- A per-WORKER circuit breaker. Module-level state is per nginx worker, which is
-- the right granularity: when AIRS is down, every worker discovers it
-- independently and stops adding its own load to the outage.
-- Opening the breaker does NOT mean allowing traffic -- what happens next is
-- still on_scan_error. It only stops paying the timeout.
-- Keyed by the AIRS endpoint it is protecting, and it has to stay keyed: two
-- routes on one worker can target genuinely different AIRS deployments via
-- `region`, and one shared table lets failures on the EU route open the breaker
-- for a healthy US one -- one region's outage becoming both regions' 503s.
local breakers = {}
local function breaker_for(config)
    local key = airs_endpoint(config) or "?"
    local b = breakers[key]
    if not b then
        b = { failures = 0, open_until = nil }
        breakers[key] = b
    end
    return b
end

local function breaker_settings(config)
    local threshold = tonumber(config.breaker_failures) or 0
    return threshold > 0, threshold, tonumber(config.breaker_cooldown_s) or 30
end

local function breaker_is_open(config)
    local on = breaker_settings(config)
    local breaker = breaker_for(config)
    if not on or not breaker.open_until then return false end
    if ngx.now() < breaker.open_until then return true end
    -- Cooldown elapsed: half-open. Let one request probe, so a transient outage
    -- self-heals without an operator touching anything.
    breaker.open_until, breaker.failures = nil, 0
    return false
end

local function breaker_record(config, healthy)
    local on, threshold, cooldown = breaker_settings(config)
    if not on then return end
    local breaker = breaker_for(config)
    if healthy then
        breaker.failures, breaker.open_until = 0, nil
        return
    end
    breaker.failures = breaker.failures + 1
    if breaker.failures >= threshold then
        breaker.open_until = ngx.now() + cooldown
        kong.log.err("SecurePrismaAIRSHandler: AIRS unreachable " .. breaker.failures ..
                     " times; breaker open for " .. cooldown .. "s (" ..
                     tostring(airs_endpoint(config)) .. ")")
    end
end

-- Exposed so a test can put a worker back in a known state.
local function breaker_reset()
    breakers = {}
end

-- A retry is only honest when the failure was transient. A 401 is a wrong API
-- key and a 400 is a malformed payload: retrying either just triples the damage
-- and the latency. 429 and 5xx and transport errors are the retriable set.
local function is_retriable(res, _err)
    if not res then return true end
    if res.status == 429 then return true end
    return res.status >= 500
end

-- The cache key. A collision here is one request inheriting another
-- request's verdict, so this is a security boundary, not a hashtable nicety --
-- which rules out ngx.sha1_bin and ngx.md5 (both have constructible collisions;
-- an attacker who can craft one gets a malicious body served a benign body's
-- `allow`). SHA-256 over the resolved profile, a separator that cannot occur in
-- JSON, and the whole encoded content object. No truncation.
--
-- resty.sha256 ships with OpenResty and therefore with Kong. If it is somehow
-- unavailable the function returns nil, which disables caching for that request
-- rather than falling back to a weaker digest.
-- What goes INTO the key, and why each part has to. kong.cache is one node-wide
-- store shared by every plugin instance on the gateway, so anything left out of
-- the digest is a request being served a verdict for content that was never
-- scanned under its own configuration. Digesting (profile, content) alone does
-- NOT mean "no two profiles and no two legs can ever share an entry":
--
--   * the LEG is not implicit in which content field is populated. An OpenAI
--     tool-call reply has message.content = null, so no response text is
--     extracted, `response` stays nil and the response leg's content object is
--     byte-identical to the prompt leg's -- the response leg would replay the
--     prompt leg's allow and never reach AIRS. The MCP legs collide the same way
--     whenever the reply yields no output.
--   * the TENANT has to be in it. Two routes with different api_key (different
--     AIRS tenants) or different regional endpoints, whose profiles are both
--     named "default" -- a common name -- otherwise hash identically, and the
--     permissive tenant's allow is replayed for the strict tenant.
--   * profile_name "X" and profile_id "X" must not hash identically.
--   * the TRUNCATION settings have to be in it, because limit_payload runs
--     inside send_scan, i.e. AFTER the key is computed. A route that scans only
--     the first 100 chars would otherwise publish an allow under the FULL
--     content's key, which a route with the default cap then consumes as a
--     full-content allow.
--
-- Everything that changes what "this content was allowed" MEANS belongs in the
-- digest. The api_key is hashed, never stored: this key can appear in a shm
-- dump.
local function verdict_cache_key(config, leg, payload)
    local content = payload and payload.contents and payload.contents[1]
    if type(content) ~= "table" then return nil end
    local ok_enc, encoded = pcall(cjson.encode, content)
    if not ok_enc then return nil end

    local profile = "?"
    if payload.ai_profile then
        if payload.ai_profile.profile_name then
            profile = "name:" .. tostring(payload.ai_profile.profile_name)
        elseif payload.ai_profile.profile_id then
            profile = "id:" .. tostring(payload.ai_profile.profile_id)
        end
    end

    local ok_mod, sha256 = pcall(require, "resty.sha256")
    if not ok_mod or not sha256 then return nil end
    local ok_key, key = pcall(function()
        local function field(d, v)
            d:update(tostring(v))
            d:update("\0")          -- a separator that cannot occur in JSON
        end
        local d = sha256:new()
        field(d, "tenant")
        field(d, airs_endpoint(config) or "")
        field(d, tostring(config.api_key or ""))
        field(d, profile)
        field(d, "leg:" .. tostring(leg or "?"))
        field(d, "limit:" .. tostring(config.sse_max_scan_chars or "") ..
                 ":" .. tostring(config.sse_truncation_fail_closed))
        d:update(encoded)
        return "prisma-airs:v2:" .. ngx.encode_base64(d:final())
    end)
    if not ok_key or type(key) ~= "string" then return nil end
    return key
end

-- The caching wrapper around send_scan. Deliberately thin, and
-- deliberately allow-only:
--   * a cached BLOCK would freeze a false positive in place for the whole TTL,
--     and a block ends the request anyway, so it is the cheap case;
--   * a cached ERROR would turn a momentary AIRS outage into a sticky one.
-- Only a clean `allow` with a verdict body is stored: nothing timed out or failed,
-- and no masked copy came with it. A block that becomes a mask is never stored,
-- so one request's redaction can't be applied to another's content.
-- A long conversation goes out in pieces, and each piece has an entry of its own:
-- with the cache on, the next call of the same conversation only sends what is new.
local function is_clean(action, body)
    return action == "allow" and type(body) == "table" and not (filled(body.timeout) or filled(body.error)
        or filled(body.errors) or filled(body.prompt_masked_data) or filled(body.response_masked_data))
end

local function send_scan_cached(config, leg, payload, uncached)
    local ttl = tonumber(config.verdict_cache_ttl_s) or 0
    if ttl <= 0 then return uncached(config, payload) end

    local key = verdict_cache_key(config, leg, payload)
    if not key then return uncached(config, payload) end

    local cache = kong.cache
    if not cache or type(cache.get) ~= "function" or type(cache.probe) ~= "function" then return uncached(config, payload) end

    -- Two steps, look and store. In one step, kong.cache:get(key, options, function) would hold
    -- a lock for the whole scan, and a scan can be given up in the middle: when another piece
    -- of the same text is blocked, this one is stopped. The next call with the same text
    -- would wait for the lock until it runs out. It would also store an entry for every
    -- verdict that isn't kept, a slot in the store where Kong keeps its routes.
    local ok, left, _, cached = pcall(cache.probe, cache, key)
    if not (ok and type(cached) == "table" and (tonumber(left) or 0) > 0) then
        local action, reason, body, latency, status = uncached(config, payload)
        if is_clean(action, body) then
            pcall(cache.get, cache, key, { ttl = ttl, neg_ttl = ttl }, function()
                return { action = action, reason = reason, body = body }
            end)
        end
        return action, reason, body, latency, status
    end

    -- A cache hit is NOT a fail-open and stays out of the `gaps` list. That
    -- list's deliverable is "rate of gaps per route"; a route with the cache
    -- on would light up as if it were failing open on most requests, muting
    -- the one signal it exists to give. It gets its own counter.
    -- The stored body carries the ORIGINAL request's scan_id, report_id and
    -- detectors. Returning it verbatim would stamp one user's transaction
    -- identifiers onto another's record, so an investigator pivoting from a
    -- log line to that scan_id in SCM would find a scan of somebody else's
    -- request. The verdict is shared; the identity is not. `cached = true`
    -- and a nil latency say plainly that no scan happened on THIS request --
    -- a hard-coded 0 would poison the scan-latency series.
    local body = cached.body
    if type(body) == "table" then
        local copy = {}
        for k, v in pairs(body) do copy[k] = v end
        copy.scan_id, copy.report_id = nil, nil
        copy.prisma_airs_cached_from = body.scan_id or "unknown"
        body = copy
    end
    return cached.action, cached.reason, body, nil, 200
end

-- Returns: action, reason, airs_body, latency_ms, http_status
-- The decoded body is returned, not dropped: scan_id, report_id and the
-- per-detector booleans are otherwise unavailable to both the 403 and the log.
local function send_scan(config, payload)
    local started = ngx.now and ngx.now() or nil
    local function elapsed()
        if not started then return nil end
        return math.floor((ngx.now() - started) * 1000 + 0.5)
    end

    if breaker_is_open(config) then
        return "error", "AIRS circuit breaker is open; scan skipped.", nil, elapsed()
    end

    local ok_enc, request_payload_json = pcall(cjson.encode, payload)
    if not ok_enc then
        return "error", "Internal plugin error: Could not encode payload.", nil, elapsed()
    end

    log_payload(config, "Sending scan payload: " .. string.sub(request_payload_json, 1, 500))

    local connect_ms, send_ms, read_ms = scan_timeouts(config)
    local attempts = 1 + math.max(0, math.floor(tonumber(config.scan_retries) or 0))

    local res, err
    for attempt = 1, attempts do
        local httpc = http.new()
        httpc:set_timeouts(connect_ms, send_ms, read_ms)

        res, err = httpc:request_uri(airs_endpoint(config), {
            method = "POST",
            body = request_payload_json,
            headers = {
                ["Content-Type"] = "application/json",
                ["Accept"] = "application/json",
                ["x-pan-token"] = config.api_key
            },
            ssl_verify = config.ssl_verify
        })
        -- No set_keepalive call belongs here: request_uri() has already
        -- returned the socket to the pool on lua-resty-http >= 0.16 (what Kong
        -- 3.x bundles), so one would act on a closed connection and emit a warn
        -- per scan -- noise that reads like a pooling bug and is not one.

        if not is_retriable(res, err) then break end
        if attempt < attempts then
            log_debug(config, "AIRS scan attempt " .. attempt .. " failed (" ..
                      tostring(res and res.status or err) .. "); retrying.")
        end
    end

    if not res then
        breaker_record(config, false)
        return "error", "API call failed: " .. tostring(err), nil, elapsed()
    end

    local res_body_str = res.body
    -- An answer came back, even a rejecting one: AIRS is reachable. Only transport failures
    -- and 5xx count against the breaker. HTTP 429 doesn't: a tenant is at its limit, and one
    -- caller with a very long text could stop the scans of all others.
    breaker_record(config, res.status < 500)

    if res.status ~= 200 then
        local reason = "API returned non-200 status: " .. res.status
        if res_body_str and res_body_str ~= "" then
            reason = reason .. " Body: " .. string.sub(res_body_str, 1, 500)
        end
        return "error", reason, nil, elapsed(), res.status
    end

    if not res_body_str or res_body_str == "" then
        return "error", "API response body was empty, despite 200 OK status.", nil, elapsed(), 200
    end

    local ok_dec, res_body_json = pcall(cjson.decode, res_body_str)
    if not ok_dec then
        return "error", "Failed to decode API response JSON: " .. tostring(res_body_json), nil, elapsed(), 200
    end

    local action = type(res_body_json) == "table" and res_body_json.action
    if type(action) == "string" then action = lower(action) end
    log_debug(config, "AIRS verdict: " .. tostring(action) .. " category: " ..
        tostring(type(res_body_json) == "table" and res_body_json.category or nil))
    if type(action) ~= "string" then
        return "error", "'action' field not found in API response.",
               type(res_body_json) == "table" and res_body_json or nil, elapsed(), 200
    end

    return action, "Verdict received from security scan.", res_body_json, elapsed(), 200
end

-- ============================================================================
-- ONE VERDICT FOR ONE LEG
--
-- Every text gets a scan of its own: of several texts in one scan, Prisma AIRS
-- judges only the last one. They go out side by side, the newest first.
--
-- HTTP 429: Prisma AIRS takes only so many scans a second and so many tokens a
-- minute from a tenant. The same piece is tried again every second, until nothing
-- has got through for rate_limit_wait_s seconds. A piece that loses its connection
-- or gets HTTP 5xx is tried again, too, if other pieces have got an answer: one
-- hiccup must not stop a call that needs a hundred scans.
--
-- contents: { content, ... } places: for each of them where a mask may stand, or nil
-- Returns { verdict = "allow" | "block" | "mask" | "error", reason =, body =, ms =,
--           refused = true if Prisma AIRS doesn't take this content or this profile,
--           copies = { { sent =, copy =, json =, block = }, ... }, unmasked = true if a copy is missing }
-- ============================================================================
local SCAN_DEADLINE_S = 120
local RANK = { allow = 0, mask = 1, error = 2, block = 3 }

-- The masked copies in one answer: { sent =, copy =, json =, place =, blocked = true if the entry says "sensitive data" }
local function copies_in(content, body)
    local out = {}
    local function add(sent, copy, in_json, place)
        if type(copy) == "table" and (filled(copy.data) or filled(copy.pattern_detections)) then
            out[#out + 1] = { sent = sent, copy = copy, json = in_json, place = place }
        end
    end
    local open = false          -- a finding without a copy
    if content.tool_event then
        for _, side in ipairs({ "input", "output" }) do
            local found = type(body.tool_detected) == "table" and body.tool_detected[side .. "_detected"]
            local entries = type(found) == "table" and type(found.detection_entries) == "table" and found.detection_entries or {}
            for _, e in ipairs(entries) do
                local count = #out
                if type(e) == "table" then
                    add(content.tool_event[side], e.masked_data, true, side)
                    if side == "output" and #out == count and type(e.detections) == "table" and e.detections.dlp == true then open = true end
                end
            end
        end
    else
        add(content.prompt, body.prompt_masked_data, false, "prompt")
        add(content.response, body.response_masked_data, false, "response")
    end
    return out, open
end

local function scan_all(config, leg, contents, places, model, asking)
    local base = wrap_scan_payload(config, nil, model)
    local started = ngx.now()
    local moved, through, stopped, next_one = started, false, false, #contents      -- through: some scan has got an answer
    local patience = tonumber(config.rate_limit_wait_s) or 30
    local answers = {}

    local function one(i)
        local payload = { transaction_id = base.transaction_id, session_id = base.session_id,
                          ai_profile = base.ai_profile, metadata = base.metadata, contents = { contents[i] } }
        local hiccups = 0
        while true do
            local action, reason, body, ms, status = send_scan_cached(config, leg, payload, send_scan)
            if status == 200 then moved, through = ngx.now(), true end
            local again = status == 429 and patience > 0 and ngx.now() - moved < patience
            if action == "error" and (not status or status >= 500) and through and hiccups < 3
                and not breaker_is_open(config) then
                again, hiccups = true, hiccups + 1
            end
            if not again or stopped or not ngx.sleep or ngx.now() - started >= SCAN_DEADLINE_S then
                local verdict, why = judge(action, reason, body, places and places[i])
                return { verdict = verdict, reason = why, body = body, ms = ms, status = status }
            end
            ngx.sleep(1)
        end
    end
    local function worker(number)
        while not stopped and next_one >= 1 do
            local i = next_one
            next_one = i - 1
            if ngx.now() - started >= SCAN_DEADLINE_S then
                answers[i] = { verdict = "error", reason = "two minutes were not enough to scan the whole text", late = true }
                break
            end
            local ok, answer = pcall(one, i)
            answers[i] = ok and answer or { verdict = "error", reason = "Internal plugin error: " .. tostring(answer) }
            -- A block that stays one: what the others say doesn't matter any more. In monitor mode everything is scanned.
            if answers[i].verdict == "block" and enforcing(config) then stopped = true end
        end
        return number
    end

    local side_by_side = min(#contents, tonumber(config.scan_concurrency) or 8)
    if side_by_side > 1 and ngx.thread and ngx.thread.spawn then
        local threads, running = {}, {}
        for k = 1, side_by_side do
            threads[k] = ngx.thread.spawn(worker, k)
            running[k] = threads[k]
        end
        -- Waits for one after the other, so that a block ends the waiting.
        while #running > 0 and not stopped do
            local ok, number = ngx.thread.wait(unpack(running))
            if not ok or not threads[number] then break end
            for k = #running, 1, -1 do
                if running[k] == threads[number] then table.remove(running, k) end
            end
        end
        for _, thread in ipairs(running) do ngx.thread.kill(thread) end
    else
        worker(1)
    end

    local result, found = { verdict = "allow", reason = "", ms = nil, copies = {}, count = #contents }, 0
    local cached = 0
    for i = #contents, 1, -1 do
        local a = answers[i]
        if not a and not stopped then a = { verdict = "error", reason = "not every part of the text was scanned" } end
        if a then
            found = found + 1
            local rank = RANK[a.verdict] or RANK.block        -- an action nobody knows is no "allow"
            if a.verdict == "error" and (a.status == 400 or a.status == 413 or a.status == 422 or a.late) then
                -- A caller could cause this, so it isn't the outage of a scanner.
                a.refused = true
            end
            if not result.body and found == 1 or rank > (RANK[result.verdict] or RANK.block)
                or (rank == RANK.error and a.refused and not result.refused and result.verdict == "error") then
                result.verdict, result.reason, result.body, result.refused = a.verdict, a.reason, a.body, a.refused
            end
            if a.body and a.body.prisma_airs_cached_from then cached = cached + 1 end
            if config.apply_dlp_masking and a.body and (a.verdict == "mask" or a.verdict == "allow") then
                local place, some = places and places[i], false
                local copies, open = copies_in(contents[i], a.body)
                for _, c in ipairs(copies) do
                    if place and c.place == place then
                        some = true
                        c.block = a.verdict == "mask"
                        result.copies[#result.copies + 1] = c
                    elseif asking or c.place == "output" then
                        -- a copy where no mask may stand: the arguments of a tool, or a list of tools
                        result.unmasked = true
                    end
                end
                if a.verdict == "mask" and (open or not some) then result.unmasked = true end      -- blocked, but nothing to mask is shown
            end
        end
    end
    result.cached = cached
    result.ms = math.floor((ngx.now() - started) * 1000 + 0.5)
    if cached == #contents then result.ms = nil end
    return result
end

-- The values of all copies of one leg. Returns nil if there is nothing to mask.
local function values_of(results)
    local values, any = new_values(), false
    for _, r in ipairs(results) do
        if r.unmasked then values.broken = true; any = true end
        for _, c in ipairs(r.copies) do
            local taken = take_values(values, c.sent, c.copy, c.json, c.block)
            if c.block then
                any = true
                if not taken then values.broken = true end
            else
                any = any or taken or values.broken
            end
        end
    end
    if not any then return nil end
    return values
end

-- ============================================================================
-- SAYING NO
-- ============================================================================

-- An AIRS API failure -- transport error, non-200, empty body, undecodable JSON
-- -- is the SCANNER being unavailable, not a verdict about the content.
-- on_scan_error covers content we could not inspect; this covers the inspector
-- being down. The default is "block": no verdict, no passage. "allow" is the
-- internal-productivity case, and it is loud -- a silent fail-open is
-- indistinguishable from a working guardrail.
-- Returns true when the request should be allowed through despite the failure.
local function api_error_allows(config, reason)
    if (config and config.on_api_error) ~= "allow" then return false end
    pcall(function()
        kong.log.err("SecurePrismaAIRSHandler: AIRS unavailable and on_api_error=allow; " ..
            "forwarding UNSCANNED. Reason: " .. tostring(reason))
    end)
    -- The detail travels with the gap: `api_error_allowed` on its own gives no
    -- indication of WHICH failure -- timeout, 502, undecodable body, breaker
    -- open. Every record_gap call site passes one, so that an operator never has
    -- to parse prose to count them.
    record_gap("api_error_allowed", tostring(reason))
    -- And the scan entry itself must stop claiming this request was enforced.
    note_failed_open("AIRS unavailable; forwarded by on_api_error=allow")
    -- The fail-open check runs before the enforcement-mode check in both deny
    -- functions, so the monitor-mode marker has to be set here too. Without it
    -- the header goes missing on exactly the requests where nothing was
    -- enforced.
    if not enforcing(config) then mark_unenforced() end
    return true
end

-- Prisma AIRS answers 400, 413 or 422 for content it doesn't take, and for a
-- profile that doesn't exist. A caller could cause the first on purpose, so this
-- is content nobody has inspected (on_scan_error), not an outage (on_api_error).
local function refusal_allows(config, reason)
    if enforcing(config) and (config.on_scan_error or "block") ~= "allow" then return false end
    scan_gap(config, "AIRS did not take the text: " .. tostring(reason))
    note_failed_open("AIRS did not take the text; forwarded by configuration")
    return true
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
-- An MCP client that receives a bare HTTP 403 sees a TRANSPORT
-- failure, not a tool failure, and some SDKs tear the session down. Answer in
-- the protocol the caller is speaking, echoing its id. rpc_id is JSON: 7, "a" with its quotes, or nil.
-- Returns only in monitor mode; otherwise kong.response.exit has already halted
-- the request and nothing after the call site runs.
local function deny_mcp(config, result, rpc_id, block_message)
    local verdict, reason = result.verdict, result.reason
    log_error(reason, verdict)
    -- Checked before enforcement mode (see api_error_allows), because
    -- "the scanner is down" is a different question from "is this route
    -- enforcing", and an operator who set both should get the fail-open they
    -- asked for rather than a 503.
    if verdict == "error" then
        if result.refused then
            if refusal_allows(config, reason) then return end
        elseif api_error_allows(config, reason) then
            return
        end
    end
    if not enforcing(config) then mark_unenforced(); return end
    local failed = verdict == "error"
    -- JSON-RPC 2.0 requires the `id` member on an error response, and Null when it could not
    -- be determined: response-phase gaps have no single call to answer for. It is written as it
    -- came: as a number of Lua, 9007199254740993 would become another one, and the client
    -- couldn't find its call. In a batch, every call gets an answer: none of them goes on.
    local ids, batch = { rpc_id }, false
    if kong.ctx.plugin.is_batch then
        ids = {}
        for _, called in ipairs(kong.ctx.plugin.called or {}) do ids[#ids + 1] = called.rpc_id end
        batch = #ids > 0
    end
    -- MCP answers a call with HTTP 200, also if the answer is an error. With HTTP 403, the official Python library ends
    -- the whole session (measured with 1.30). What has no id gets no answer in MCP, but an HTTP error.
    local status = #ids > 0 and 200 or (failed and 503 or 403)
    local answer = cjson.encode({
        code = failed and -32003 or -32001,
        message = block_message,
        data = result.mask_reason and { reason = result.mask_reason } or nil,
    })
    drop_old_headers()
    -- A client that never learns its session id cannot make a second call, so it goes along: a block has to read as one
    -- refused tool, not as a dead session.
    local headers, ok, session = { ["Content-Type"] = "application/json; charset=utf-8" }, pcall(kong.response.get_header, "Mcp-Session-Id")
    if ok and type(session) == "string" and session ~= "" then headers["Mcp-Session-Id"] = session end
    for i = 1, max(1, #ids) do ids[i] = '{"jsonrpc":"2.0","id":' .. (ids[i] or "null") .. ',"error":' .. answer .. "}" end
    return kong.response.exit(status, batch and "[" .. concat(ids, ",") .. "]" or ids[1], headers)
end

-- A denial returns machine-readable diagnostics -- scan_id, category, the leg
-- and the verdict source. Without them a false positive can only be
-- investigated through 403-vs-503 and a handful of English strings. `reason`
-- of the scanner stays SERVER-SIDE: it concatenates AIRS's own error body, which
-- must never be returned verbatim to an untrusted caller. The `reason` in the
-- answer is only ever mask-unsafe or mask-incomplete.
-- Returns only in monitor mode; otherwise kong.response.exit has already halted
-- the request and nothing after the call site runs.
local function deny(config, result, block_message, leg)
    local verdict, reason, airs_body = result.verdict, result.reason, result.body
    log_error(reason, verdict)
    if verdict == "error" then
        if result.refused then
            if refusal_allows(config, reason) then return end
        elseif api_error_allows(config, reason) then
            return
        end
    end
    if not enforcing(config) then mark_unenforced(); return end
    drop_old_headers()
    if verdict_status(verdict) == 503 then
        return kong.response.exit(503, {
            message = "Security scanning temporarily unavailable.",
            leg = leg,
            verdict_source = "scanner_unavailable",
        })
    end
    return kong.response.exit(403, {
        message = block_message,
        leg = leg,
        verdict_source = "airs",
        reason = result.mask_reason,
        scan_id  = type(airs_body) == "table" and airs_body.scan_id or nil,
        category = type(airs_body) == "table" and airs_body.category or nil,
    })
end

-- ============================================================================
-- THE PHASES
-- ============================================================================

-- The values of a header, one after the other if it was sent more than once. Kong's own
-- functions return the first 100 headers. nginx knows them all, so it is asked, too.
local function header_of(...)
    local all = ""
    local function add(v)
        if type(v) == "table" then
            for _, x in ipairs(v) do add(x) end
        elseif v ~= nil and not find(all, tostring(v), 1, true) then
            all = all .. (all == "" and "" or "; ") .. tostring(v)
        end
    end
    for _, ask in ipairs({ ... }) do
        local ok, v = pcall(ask)
        if ok then add(v) end
    end
    return all
end
local function request_header(name)
    return header_of(function() return ngx.var["http_" .. gsub(name, "-", "_")] end,
                     function() return kong.request.get_headers()[name] end)
end
local function reply_header(name)
    return header_of(function() return ngx.header[name] end, function() return kong.response.get_header(name) end)
end

-- What Content-Encoding can say about a body that isn't packed. A charset doesn't belong there, but some programs
-- write it. "none" keeps a proxy from packing a stream.
local NOT_PACKED = set("identity", "none", "utf-8", "utf8")

-- What a request in a form carries: the values and names of its fields, and text files.
-- Pictures, sound and other files that are no text are left out; unread gets the types of
-- the documents among them. content_type is written as it came: the boundary of a browser
-- has capital letters. Returns nil if the form can't be read, or if two programs may read
-- it in two ways.
local form_texts
do
local MOST_FIELDS = 2000
-- The charset of Western Europe has several names. Browsers and programs read all of them like windows-1252.
local WESTERN = { ["iso-8859-1"] = true, ["iso8859-1"] = true, ["iso-8859-15"] = true, ["latin1"] = true, ["latin-1"] = true, ["windows-1252"] = true }
local WINDOWS = { "€", " ", "‚", "ƒ", "„", "…", "†", "‡", "ˆ", "‰", "Š", "‹", "Œ", " ", "Ž", " ",
                  " ", "‘", "’", "“", "”", "•", "–", "—", "˜", "™", "š", "›", "œ", " ", "ž", "Ÿ" }
local function western(c)
    local n = byte(c)
    return n < 160 and WINDOWS[n - 127] or char(n < 192 and 194 or 195, n < 192 and n or n - 64)
end
function form_texts(raw, content_type, unread)
    local out, kind, count = {}, lower(content_type), 0
    local function add(s, file)         -- file: its type, if it is one
        local content, strange, all = nil, 1, 1
        if not (file and is_noise(s, 2)) then content, strange, all = text.of_bytes(s) end
        if file and strange * 2 >= all then
            if find(file, "^image/") or find(file, "^audio/") or find(file, "^video/") then return end
            local count = #out
            readable_parts(s, out)
            if #out == count and #s >= 100 then unread[#unread + 1] = file == "" and "unknown" or sub(match(file, "^[^;,]*"), 1, 100) end
            return
        end
        if find(content, "%z") then content = gsub(content, "%z", " ") end
        if not blank(content) then out[#out + 1] = spaced(content) end
    end
    if find(kind, "application/x-www-form-urlencoded", 1, true) then
        for pair in gmatch(raw, "[^&]+") do
            count = count + 1
            if count > MOST_FIELDS then return nil end
            local name, value = match(pair, "^([^=]*)=?(.*)$")
            name, value = unescape_uri((gsub(name, "%+", " "))), unescape_uri((gsub(value, "%+", " ")))
            if not looks_technical(name, {}) then add(name) end
            add(value)
        end
        return out
    end
    local _, at = find(kind, "boundary%s*=%s*")
    local boundary = at and (match(content_type, '^"([^"]+)"', at + 1) or match(content_type, "^[^%s;,\"]+", at + 1))
    if not find(kind, "multipart/", 1, true) or not boundary or find(kind, "boundary%s*[=*]", at + 1) then return nil end
    -- A boundary with other signs, or something else behind it: some programs read more of it than others
    local _, behind = find(content_type, boundary, at + 1, true)
    if find(boundary, "[^%w'()+_./:=?-]") or not (find(content_type, '^"?%s*$', behind + 1) or find(content_type, '^"?%s*;', behind + 1)) then
        return nil
    end

    -- One part: its head, a blank line, its value. In the head stand its name and its type; everything else in it is a text.
    local function part(s)
        local head, value = "", nil
        local _, stop = find(s, "^\r?\n")
        if stop then value = sub(s, stop + 1)
        else
            local from, to = find(s, "\r?\n\r?\n")
            if not from then return add(s) end
            head, value = sub(s, 1, from - 1), sub(s, to + 1)
        end
        local file, own = nil, ""
        for line in gmatch(head, "[^\r\n]+") do
            local name = lower(match(line, "^([%w-]+)%s*:") or "")
            if name == "content-disposition" then
                for v in gmatch(line, '"([^"]*)"') do if not looks_technical(v, {}) then add(unescape_uri(v)) end end
                local rest = gsub(line, '"[^"]*"', "")
                if #rest > 100 then add(rest) end
                if find(lower(rest), "filename", 1, true) then file = file or "" end
            elseif name == "content-type" then
                own = lower(match(line, ":%s*(.*)$"))
                if #line > 100 then add(line) end
            elseif name == "content-transfer-encoding" then
                if not find(lower(line), ":%s*[78]bit%s*$") and not find(lower(line), ":%s*binary%s*$") then return false end
            else
                add(line)
            end
        end
        if other_charset(value, own) then
            -- Programs in Java send texts in ISO-8859-1. A backend may read them as UTF-8 all the same, so both go out.
            local charset = match(own, "charset%s*=%s*[\"']?([^%s\"';,]*)")
            if not WESTERN[charset] or find(match(own, "charset(.*)$"), "charset", 1, true) then return false end
            add((gsub(value, "[\128-\255]", western)), file and own)
        end
        add(value, file and own)
    end

    -- A boundary stands at the beginning of a line, with nothing but blanks behind it. A program picks one that stands
    -- nowhere else in the form, and ends all lines around it in the same way. In other forms, two programs can find
    -- different parts.
    local mark, i, from, ends = "--" .. boundary, 1, nil, nil
    local function same(line_end)
        ends = ends or line_end
        return ends == line_end
    end
    while true do
        local a, b = find(raw, mark, i, true)
        local last = a and sub(raw, b + 1, b + 2) == "--"
        local stop
        if a and (a == 1 or byte(raw, a - 1) == 10) then
            _, stop = find(raw, "^[ \t]*\r?\n", last and b + 3 or b + 1)
            if stop and not same(byte(raw, stop - 1) == 13 and 13 or 10) then return nil end
            if not stop and not find(raw, "[^ \t]", last and b + 3 or b + 1) then stop = #raw end
            if a > 1 and not same(byte(raw, a - 2) == 13 and 13 or 10) then return nil end
        end
        if a and not stop then return nil end
        tick(1)
        if not a or stop then
            local s = sub(raw, from or 1, (a or #raw + 1) - 1)
            if a and from and byte(s, #s) == 10 then s = sub(s, 1, byte(s, #s - 1) == 13 and -3 or -2) end
            if from then
                count = count + 1
                if count > MOST_FIELDS or part(s) == false then return nil end
            elseif not blank(s) then
                add(s)                                  -- before the first boundary, or there is none
            end
            if not a then break end
            from = stop + 1
            if last then
                if find(raw, "%S", from) then add(sub(raw, from)) end           -- behind the last one
                break
            end
        end
        i = b + 1
    end
    return from and out or nil
end
end

-- Unpacks gzip, up to `most` bytes: a small file can unpack to gigabytes. Other
-- encodings can't be read here. Returns nil if it isn't possible.
local function run_zlib(way, s, most)
    local ok, zlib = pcall(require, "ffi-zlib")
    if not ok or type(zlib) ~= "table" or type(zlib[way]) ~= "function" then return nil end
    local at, size, out = 1, 0, {}
    local function input(n)
        if at > #s then return nil end
        at = at + n
        return sub(s, at - n, at - 1)
    end
    local function output(part)
        size = size + #part
        if most and size > most then return nil, "too long" end      -- no error(): the library frees its memory only if it ends itself
        out[#out + 1] = part
        return true
    end
    local ok2, done = pcall(zlib[way], input, output)
    return ok2 and done and concat(out) or nil
end
local function deflate(s) return run_zlib("deflateGzip", s) end
local function inflate(s, most)
    local out = run_zlib("inflateGzip", s, most)
    -- A file can have several members, one behind the other. Only the first was unpacked, and a client unpacks all of
    -- them. If the last byte isn't needed, there is something behind the first one.
    if out and run_zlib("inflateGzip", sub(s, 1, -2), most) then return nil end
    return out
end

-- A reply goes to the client only once it is scanned, so it can be replaced as a
-- whole. The old length has to go: Kong leaves it in place, and a client would wait
-- for bytes that never come. No new one is set, because a plugin behind this one can
-- change the reply, too (`ai-proxy` translates it). Without a length, Kong sends chunks.
-- A packed reply is packed again: a plugin behind this one may have seen that it was packed.
local function replace_reply(body, packed)
    local again = packed and deflate(body)
    drop_old_headers()
    if again then
        body = again
        pcall(kong.response.set_header, "Content-Encoding", "gzip")
    end
    if pcall(kong.response.set_raw_body, body) then
        pcall(kong.response.clear_header, "Content-Length")
        return
    end
    -- Kong before 3.12: the body can't be replaced in this phase, but the reply can be answered here.
    -- All other headers of the backend stay.
    local ok_status, status = pcall(kong.response.get_status)
    return kong.response.exit(ok_status and status or 200, body)
end

-- Between two steps with a long text, the other requests of this worker get their turn. See tick(), too.
local function pause(s) if #s > 200000 and ngx.sleep then ngx.sleep(0) end end

-- So many entries may the JSON of a request or a reply have: one for eight bytes of the longest one that is allowed.
local function most_values(bytes) return max(100000, floor((tonumber(bytes) or 8388608) / 8)) end

local function scan_size(config) return tonumber(config.sse_max_scan_chars) or 20000 end

-- More than this many scans for one leg would hold a call for minutes. Then it is
-- content nobody can inspect completely. sse_truncation_fail_closed = false scans
-- the newest pieces and lets the call go on.
local MOST_SCANS = 400
local function too_many(config, contents)
    if #contents <= MOST_SCANS then return false end
    if config.sse_truncation_fail_closed ~= false then return true end
    for _ = 1, #contents - MOST_SCANS do table.remove(contents, 1) end
    record_gap("truncated", "only the newest " .. MOST_SCANS .. " pieces of the text were scanned")
    return false
end

local function server_name(config)
    -- server_name names the MCP SERVER, not the gateway: one node fronting
    -- several MCP servers otherwise produces indistinguishable scans and nothing
    -- says which server served a poisoned tool.
    if config.mcp_server_name and config.mcp_server_name ~= "" then return config.mcp_server_name end
    local ok, svc = pcall(kong.router.get_service)
    if ok and type(svc) == "table" and svc.name and svc.name ~= "" then return svc.name end
    return airs_app_name(config)
end

-- Where a mask may stand in each scan. Never in what a client sends to an MCP
-- server: a tool must not run with changed arguments. Never in a list of tools:
-- there Prisma AIRS masks a text of its own, so its places don't fit.
local function mask_places(config, contents, asked)
    if not config.apply_dlp_masking or not enforcing(config) or asked == "mcp" then return nil end
    local places = {}
    for i, c in ipairs(contents) do
        if c.response then places[i] = "response"
        elseif c.prompt then places[i] = "prompt"
        elseif c.tool_event and c.tool_event.metadata.method == "tools/call" then places[i] = "output" end
    end
    return places
end

-- Scans one leg, writes the record, and says no if need be. Returns the result, or nil if the call has been let through
-- without a clean verdict (monitor mode, or a setting that allows it).
local function scan_leg(config, leg, contents, places, model, say_no)
    local asking = leg == "prompt" or leg == "tool_request"
    local result = scan_all(config, leg, contents, places, model, asking)
    result.entry = record_scan(config, leg, result)
    if result.unmasked and not places and enforcing(config) and (result.verdict == "allow" or result.verdict == "mask") then
        -- Prisma AIRS wants something masked that this plugin doesn't change
        say_no({ verdict = "block", reason = "Masking: " .. "AIRS found sensitive data that could not be masked safely",
                 mask_reason = "mask-unsafe", body = result.body })
        return nil
    end
    if result.verdict == "allow" or result.verdict == "mask" then return result end
    say_no(result)
    -- fail-open: what the other scans have found is still masked
    return result.verdict == "error" and enforcing(config) and result or nil
end

local MASK_NOTES = {
    unsafe = "AIRS found sensitive data that could not be masked safely",
    incomplete = "a readable copy of the sensitive data would have been left",
}

-- Replaces the values that were found. Returns the new text, or nil if nothing changes.
local function apply_mask(results, docs, whole, marks, how, say_no)
    local values = values_of(results)
    if not values then return nil end
    local status, body = "unsafe", nil
    if not values.broken and #values.order > 0 then
        local ok, s, new = pcall(mask_docs, values, docs, whole, marks, how)
        if ok then status, body = s, new
        else kong.log.err("SecurePrismaAIRSHandler: masking failed: " .. tostring(s)) end
    end
    if status == "ok" then
        note_masked(results)
        return body
    end
    local result
    for _, r in ipairs(results) do if r.verdict == "mask" or not result then result = r end end
    say_no({ verdict = "block", reason = "Masking: " .. MASK_NOTES[status], mask_reason = "mask-" .. status, body = result.body })
    return nil
end

-- No plugin can read what goes through a WebSocket connection. A handshake is always a GET:
-- in every other call the Upgrade header means nothing, and is taken out. Returns true if
-- the connection will be upgraded.
local function upgrades(method)
    local function asked()
        local ok, kong_does = pcall(function() return ngx.var.upstream_upgrade end)
        if ok and kong_does ~= nil then return kong_does ~= "" end
        return find(lower(tostring(kong.request.get_header("upgrade") or "")), "websocket", 1, true) ~= nil
    end
    if method ~= "GET" and asked() then
        pcall(function() ngx.var.upstream_upgrade, ngx.var.upstream_connection = "", "keep-alive" end)
    end
    return asked()
end

-- Kong's AI plugins run behind this one. In 3.11 to 3.15, they set ngx.ctx.buffered_proxying to nil for a call that
-- wants a stream: then no `response` phase comes, and the reply isn't scanned. As a default of the table, the value
-- outlives that. Kong takes the default away before it uses the table for another request (tablepool).
local function keep_buffering()
    local major, minor = match(tostring(kong.version), "^(%d+)%.(%d+)")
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

-- The opposite: a stream that isn't scanned doesn't have to wait here until it is complete.
local function let_it_flow()
    pcall(function()
        ngx.ctx.prisma_airs_flows = true                -- for needs_response_buffering, below
        ngx.ctx.buffered_proxying = nil
        local default = getmetatable(ngx.ctx)
        default = default and default.__index
        if type(default) == "table" and rawget(default, "buffered_proxying") then setmetatable(ngx.ctx, getmetatable(default)) end
    end)
end

-- Files that are no text are not scanned. The record says which ones there were.
local function note_unread(files)
    if not files or #files == 0 then return end
    local e = evidence()
    e.unread_files = e.unread_files or {}
    for _, kind in ipairs(files) do if #e.unread_files < 20 then e.unread_files[#e.unread_files + 1] = kind end end
    pcall(kong.log.set_serialize_value, "airs", e)
end

-- ACCESS PHASE. Returns if the request goes on.
local function check_request(config)
    log_debug(config, "Access phase triggered.")
    -- Kong before 3.9 raises an error here for a client that speaks HTTP/2: it can't show a reply to plugins then.
    local shown = pcall(kong.service.request.enable_buffering)

    -- Only this plugin sets X-AIRS-Profile-Used, so clear whatever arrived: a
    -- client-supplied value that passes straight through reaches a backend
    -- trusting it for audit.
    --
    -- It has to happen HERE, as the first thing the phase does. Anywhere further
    -- down -- below the MCP branch, or below the earlier returns (no body,
    -- oversize-forwarded-by-config, unreadable body) -- and the spoofed header
    -- survives to the upstream on every MCP request, every GET, and both opted-in
    -- pass-through paths. A guard that only runs on the paths that were never the
    -- problem is not a guard.
    pcall(function() kong.service.request.clear_header("X-AIRS-Profile-Used") end)

    -- A packed reply can't be read, so the backend is asked for a plain one.
    if config.scan_responses ~= false then
        pcall(kong.service.request.set_header, "Accept-Encoding", "identity")
    end

    local ctx = kong.ctx.plugin
    local method = "POST"
    do
        local ok, m = pcall(kong.request.get_method)
        if ok and type(m) == "string" then method = m end
    end
    -- Nothing in this request can be scanned. In monitor mode it is only written down.
    local function refuse(status, message, why)
        log_error(why, "unscannable")
        ctx.asked = "llm"
        if enforcing(config) then return kong.response.exit(status, { message = message }) end
        record_gap("scan_gap", why)
        mark_unenforced()
    end
    local unseen = upgrades(method) and "a WebSocket connection: no plugin can read what goes through it"
        or not shown and config.scan_responses ~= false
        and "this version of Kong can't show a plugin the reply to a client that speaks HTTP/2 (3.9 and newer can)"
    if unseen then
        if scan_gap(config, unseen) then
            return kong.response.exit(403, { message = "Request blocked by security policy." })
        end
        ctx.reply_seen = true               -- it is known that nobody will see it
    elseif config.scan_responses ~= false then
        keep_buffering()
    end
    local raw, err, oversize = read_request_body(config)
    if raw == "" and method ~= "POST" and method ~= "PUT" and method ~= "PATCH" then
        -- Streamable-HTTP MCP opens its server->client channel with GET and tears sessions
        -- down with DELETE. There is nothing to scan here, but the reply is read: a server can
        -- send the result of a tool there, and a model an answer that is fetched later.
        log_debug(config, method .. " without a body; only the reply will be scanned.")
        ctx.no_request = true
        -- An MCP client asks for a stream on which the server can speak at any time. Kong hands a reply on only when it
        -- is complete, so nothing would ever arrive. MCP has an answer for servers without such a stream.
        -- With the id of the last message it got, a client fetches the rest of an answer that was interrupted: that ends.
        if method == "GET" and find(lower(request_header("accept")), "text/event-stream", 1, true)
            and request_header("last-event-id") == ""
            and (request_header("mcp-session-id") ~= "" or request_header("mcp-protocol-version") ~= "") then
            local scanned = config.scan_responses ~= false
            if scanned and enforcing(config) and config.on_scan_error ~= "allow" then
                return kong.response.exit(405, { message = "This gateway offers no stream of server messages." },
                                          { ["Allow"] = "POST, DELETE" })
            end
            -- It goes on as it is, message by message, instead of waiting here for its end.
            if scanned then scan_gap(config, "a stream of server messages (GET) can't be scanned: it has no end") end
            ctx.reply_seen = true
            let_it_flow()
        end
        return
    end
    if raw == "" then
        -- POST without a body, for example to cancel an answer. The reply is read.
        log_debug(config, method .. " without a body; only the reply will be scanned.")
        ctx.asked = "llm"
        return
    end
    if not raw then
        -- "Too large to read" and "not valid at all" are different failures and
        -- must not share one misleading 400. Oversize is a scan GAP: it goes
        -- through the same fail-closed decision as any other thing we could not
        -- inspect, and answers 413 so the caller knows which knob.
        if oversize then
            if scan_gap(config, "request body exceeds the scannable size (" .. tostring(err) ..
                                "). Raise config.max_request_body_bytes, and Kong's own " ..
                                "nginx_http_client_body_buffer_size to match.") then
                return kong.response.exit(413, { message = "Request body too large to scan." })
            end
            log_debug(config, "Oversize request body forwarded unscanned by explicit configuration.")
            ctx.no_request = true
            return
        end
        return refuse(400, "Invalid or unreadable request body.", "Could not get request body: " .. tostring(err or "empty body"))
    end

    -- ---------------------------------------------------------------- reading
    -- A backend that unpacks the body reads something else than what stands here.
    for word in gmatch(lower(request_header("content-encoding")), "[^%s,;]+") do
        if not NOT_PACKED[word] then
            return refuse(400, "Invalid or unreadable request body.", "The request is packed: " .. sub(word, 1, 100))
        end
    end
    local begin = sub(raw, 1, 3) == "\239\187\191" and 4 or 1       -- a byte order mark
    local whole = begin > 1 and sub(raw, begin) or raw
    -- Two headers with this name: a backend may take the other one, so both count.
    local content_type = request_header("content-type")
    local root, why, twice
    if not text.is_utf8(raw) then why = "it is no UTF-8"
    elseif other_charset(raw, lower(content_type)) then why = "its charset is not UTF-8"
    else
        pause(raw)
        root, why, twice = json.read(whole, { left = most_values(config.max_request_body_bytes) })
        pause(raw)
    end
    if not root then
        -- A form: a file for a transcription, an edit of a picture. JSON is read whatever its content type says.
        local unread = {}
        local fields = form_texts(raw, content_type, unread)
        note_unread(unread)
        if not fields then
            return refuse(400, "Invalid or unreadable request body.", "Could not read request body: " .. tostring(why))
        end
        local contents = {}
        for _, s in ipairs(pieces(fields, scan_size(config))) do contents[#contents + 1] = { prompt = s } end
        ctx.asked = "llm"
        if #contents == 0 then log_debug(config, "No text in this form."); return end
        scan_leg(config, "prompt", contents, nil, airs_ai_model(nil), function(result)
            return deny(config, result, "Request blocked by security policy.", "prompt")
        end)
        return
    end

    -- What another program may read there is scanned, too: the whole text if a name stands twice in one
    -- object, and the fields if it has the type of a form (curl -d sends JSON that way).
    local also = twice and { spaced(whole) } or {}
    if find(lower(content_type), "x-www-form-urlencoded", 1, true) and find(raw, "[=&]") then
        also[#also + 1] = spaced(unescape_uri((gsub(raw, "%+", " "))))
    elseif find(lower(content_type), "multipart/", 1, true) then
        local fields = form_texts(raw, content_type, {})
        if not fields and find(raw, "[\r\n]%-%-") then
            return refuse(400, "Invalid or unreadable request body.", "The request is JSON, and a form that can't be read")
        end
        for _, s in ipairs(fields or {}) do also[#also + 1] = s end
    end
    -- The entries take up a hundred times the space of the text. They are only kept if a mask may be written.
    local masking = config.apply_dlp_masking and enforcing(config)

    -- ---------------------------------------------------------------- MCP
    local messages, is_batch = mcp_messages(root)
    if messages then
        ctx.asked, ctx.called, ctx.is_batch = "mcp", {}, is_batch
        local function id_of(message)           -- of a call, as JSON. The answer of a client has the id of a question.
            local id = str(message, "method") ~= "" and get(message, "id")
            return id and (id.t == "string" and json.quote(id.v) or id.t == "number" and id.v) or nil
        end
        ctx.mcp_rpc_id = not is_batch and id_of(messages[1]) or nil

        -- A batch is scanned member by member, so its length is the number of
        -- AIRS calls a single request can ask for. Bound it, and treat the
        -- excess as a gap rather than inventing a policy: a caller must not be
        -- able to choose the gateway's outbound spend.
        local batch_cap = tonumber(config.mcp_max_batch_members) or 8
        if #messages > batch_cap then
            if scan_gap(config, "JSON-RPC batch carries " .. #messages ..
                                " members, above config.mcp_max_batch_members (" ..
                                batch_cap .. ")") then
                return deny_mcp(config, { verdict = "block", reason = "batch too large to scan" }, nil,
                                "MCP request blocked by security policy.")
            end
            ctx.asked, ctx.no_request = nil, true
            return
        end

        local server = server_name(config)
        local model = airs_ai_model(nil)
        local plans = {}
        for i = 1, #messages do
            local message = messages[i]
            local id = get(message, "id")
            local rpc_method = str(message, "method")
            local called = { method = rpc_method, id = id and id.v and (id.t .. ":" .. id.v), rpc_id = id_of(message) }
            ctx.called[i] = called
            if is_operator_control_method(config, rpc_method, message) and #also == 0 then
                log_debug(config, "MCP control message (" .. rpc_method .. ") declared by the operator")
                called.skip = true
            else
                local contents, input, name, unread = plan_mcp_request(message, scan_size(config), server)
                called.input, called.name = input, name
                note_unread(unread)
                for _, s in ipairs(i == 1 and pieces(also, scan_size(config)) or {}) do contents[#contents + 1] = { prompt = s } end
                plans[i] = contents
            end
        end
        root, messages = nil, nil
        for i, called in ipairs(ctx.called) do
            local contents, rpc_method, rpc_id = plans[i], called.method, called.rpc_id
            if contents then
                if too_many(config, contents) then
                    if scan_gap(config, "the text of the MCP message is too long to be scanned completely") then
                        return deny_mcp(config, { verdict = "oversize", reason = "too long to scan" }, rpc_id,
                                        "MCP request blocked by security policy.")
                    end
                elseif #contents == 0 then
                    log_debug(config, "MCP " .. rpc_method .. ": no text in this message.")
                else
                    -- Deliberately no `return` here. deny_mcp only comes back when it did not end the
                    -- request -- monitor mode, or an opted-in fail-open -- and returning would leave
                    -- members 2..n unscanned and unrecorded.
                    scan_leg(config, contents[1].tool_event and "tool_request" or "prompt", contents,
                             mask_places(config, contents, "mcp"), model, function(result)
                        return deny_mcp(config, result, rpc_id, "MCP request blocked by security policy.")
                    end)
                end
            end
        end
        return
    end

    -- ---------------------------------------------------------------- a request to a model
    local how = { roles = scan_roles(config), newest_only = config.scan_history == false }
    local model = airs_ai_model(str(root, "model"))
    local contents, gap, marks = plan_request(root, also, scan_size(config), how)
    if not masking then root = nil end
    pause(raw)
    ctx.asked, ctx.model = "llm", model
    if not contents then
        return refuse(403, "Request blocked by security policy.", gap)
    end
    note_unread(marks.unread)
    if too_many(config, contents) then
        if scan_gap(config, "the text of the request is too long to be scanned completely") then
            return kong.response.exit(413, { message = "Request body too large to scan." })
        end
        return
    end
    if #contents == 0 then
        log_debug(config, "No text in this request.")
        return
    end
    local function say_no(result) return deny(config, result, "Request blocked by security policy.", "prompt") end
    local result = scan_leg(config, "prompt", contents, mask_places(config, contents), model, say_no)
    if not result then return end
    if masking then
        local docs = { { s = whole, from = begin, to = #raw, root = root } }
        local body = apply_mask({ result }, docs, raw, marks, how, say_no)
        if body then
            kong.service.request.set_raw_body(body)
            for _, name in ipairs({ "Content-MD5", "Digest", "Content-Digest", "Repr-Digest" }) do
                pcall(kong.service.request.clear_header, name)          -- they describe the old one
            end
            log_debug(config, "The request goes on with masked text.")
        end
    end
    log_debug(config, "Prompt scan allowed.")
end

function SecurePrismaAIRSHandler:access(config)
    check_request(config)
    kong.ctx.plugin.passed_on = true            -- kong.response.exit doesn't come back
end

-- Kong 3.16 and newer ask this once the access phase is over. Older ones buffer as soon as a plugin has a response phase.
function SecurePrismaAIRSHandler:needs_response_buffering()
    return ngx.ctx.prisma_airs_flows ~= true
end

-- RESPONSE PHASE
function SecurePrismaAIRSHandler:response(config)
    log_debug(config, "Response phase triggered.")
    local ctx = kong.ctx.plugin
    ctx.reply_seen = true
    local mcp = ctx.asked == "mcp"

    -- An MCP server issues Mcp-Session-Id on the `initialize` RESPONSE, so the
    -- access leg legitimately has nothing to read; adopting it here is what stops
    -- the first turn of every conversation being the one that never joins its
    -- session. It costs a header read and calls no API, so it belongs ABOVE every
    -- early return: below the scan_responses knob, a latency-tuned MCP route loses
    -- correlation on exactly the initialize turn.
    if mcp then adopt_mcp_session_from_response(config) end

    -- Answers in the caller's protocol: an MCP client reads a bare 403 as a
    -- transport failure, and some SDKs tear the session down.
    local function gap_exit(detail)
        if mcp then
            return deny_mcp(config, { verdict = "block", reason = detail }, ctx.mcp_rpc_id,
                            "MCP response blocked by security policy.")
        end
        drop_old_headers()
        return kong.response.exit(403, { message = "Response blocked by security policy." })
    end

    -- A latency-sensitive route needs either one combined AIRS call or a knob to
    -- drop a phase. One call is not open to us -- the prompt verdict must arrive
    -- BEFORE the request is forwarded, and a combined prompt+response scan would
    -- mean the model had already answered. So the knob, and it is honest about
    -- what it buys: the AIRS round trip and the scan, NOT the buffering (Kong
    -- buffers because this plugin implements `response` at all -- see
    -- docs/DEPLOYMENT.md "Streaming").
    if config.scan_responses == false then
        -- The request of a CATALOGUE method carries nothing; the response is the
        -- tool-poisoning surface. So on those routes this knob is not "one AIRS call
        -- instead of two", it is ZERO calls and no enforcement in either direction.
        -- Silently. That is a gap, and it takes the same on_scan_error decision as
        -- every other gap rather than being invisible in the record.
        for _, called in ipairs(ctx.called or {}) do
            if MCP_CATALOGUE[called.method] then
                if scan_gap(config, "scan_responses=false leaves MCP catalogue methods " ..
                                    "unscanned in BOTH directions: the access leg carries " ..
                                    "no content by design and the response leg is disabled") then
                    return gap_exit("catalogue response not scannable")
                end
                return
            end
        end
        log_debug(config, "Response scanning disabled by configuration; not calling AIRS.")
        return
    end

    if ctx.called then
        local all = true
        for _, called in ipairs(ctx.called) do if not called.skip then all = false end end
        if all then return end
    end

    -- A redirect of an MCP server: the client would follow it, and talk to the server
    -- past the gateway. It mostly comes without a body, so this stands before the
    -- body is looked at.
    local ok_status, status = pcall(kong.response.get_status)
    status = ok_status and tonumber(status) or 200
    if status >= 300 and status < 400 and status ~= 304 then
        if reply_header("Location") ~= "" and (mcp or request_header("mcp-session-id") ~= ""
            or (ctx.no_request and find(lower(request_header("accept")), "text/event-stream", 1, true))) then
            mcp = true
            if scan_gap(config, "the MCP server answered with a redirect (HTTP " .. status .. ")") then
                return gap_exit("an MCP server must not redirect the client")
            end
            return
        end
    end

    -- Read the full buffered response body via the shared helper (documented
    -- response-phase PDK call first, upstream's call as fallback).
    local raw, gap = get_buffered_body()
    if not raw then
        -- An unreadable body is a gap and fails closed; a body that
        -- is genuinely empty (204, an MCP notification's 202) is not a gap.
        if gap == "unreadable" and scan_gap(config, "response body could not be read in response phase") then
            return gap_exit("response body could not be read")
        end
        log_debug(config, "No response body to scan (" .. tostring(gap) .. ").")
        return
    end

    if not ctx.asked and not ctx.no_request then
        if scan_gap(config, "original request context missing in response phase") then
            return gap_exit("original request context missing")
        end
        return
    end

    -- The response half is bounded too: max_request_body_bytes alone leaves an
    -- unbounded upstream body submitted for scanning whatever its size. Over the
    -- cap is a scan GAP -- we could not inspect all of it -- so it takes the same
    -- on_scan_error decision as every other gap rather than inventing a policy.
    local cap = tonumber(config.max_response_body_bytes) or 8388608
    if #raw > cap then
        if scan_gap(config, "response body exceeds the scannable size (" .. #raw .. " > " .. cap ..
                            " bytes). Raise config.max_response_body_bytes.") then
            return gap_exit("response too large to scan")
        end
        log_debug(config, "Oversize response body returned unscanned by explicit configuration.")
        return
    end

    -- ---------------------------------------------------------------- reading
    -- A reply with an error status is read like every other one: a server can write
    -- anything into it, and clients show it to the user and to the model. The status
    -- stays as it is, unless Prisma AIRS finds something.
    local whole, packed = raw, nil
    local encoding = lower(trim(reply_header("Content-Encoding")))
    if encoding == "gzip" or encoding == "x-gzip" then
        packed, whole = true, inflate(raw, cap)
    elseif encoding ~= "" and not NOT_PACKED[encoding] then
        whole = nil
    end
    local content_type = get_response_content_type()
    pause(raw)
    local reply = whole and read_reply(whole, content_type, mcp, most_values(cap)) or { form = "unreadable" }
    -- What an MCP server sends is JSON. If one event of a stream can't be read here, another program may read it all the same.
    if (reply.failed or 0) > 0 and (mcp or ctx.no_request) then reply = { form = "unreadable" } end
    pause(raw)

    if ctx.no_request then
        -- GET: only what a client reads as an answer. A page, a picture or a download passes.
        if reply.form == "text" or (reply.form == "unreadable" and not is_sse_content_type(content_type)
            and not find(lower(content_type or ""), "json", 1, true)) then
            return
        end
    end
    -- An answer in the form of JSON-RPC is one, whatever the request looked like.
    for _, doc in ipairs(reply.docs or {}) do mcp = mcp or mcp_messages(doc.root) ~= nil end
    if reply.form == "none" then
        log_debug(config, "No text in this response.")
        return
    end
    if reply.form == "unreadable" or (reply.form == "sse" and not mcp and config.scan_sse_responses == false) then
        if scan_gap(config, "the response can't be read completely, so it can't be scanned. content-type=" ..
                            tostring(content_type) .. " content-encoding=" .. encoding .. " raw_body_len=" .. #raw) then
            return gap_exit("the response can't be read completely")
        end
        return
    end
    if reply.form == "sse" and config.sse_set_observability_headers then
        pcall(kong.response.set_header, "x-prisma-airs-sse-detected", "true")
        pcall(kong.response.set_header, "x-prisma-airs-sse-scan-mode", "buffered")
        pcall(kong.response.set_header, "x-prisma-airs-sse-provider", config.sse_provider or "auto")
    end

    -- ---------------------------------------------------------------- the scans
    local results, all_marks = {}, { streams = {}, partly = {}, growing = false, bare = reply.bare }
    local size, how = scan_size(config), { mcp = mcp }
    local refused, masking = false, config.apply_dlp_masking and enforcing(config)
    local function scan(leg, contents, marks, say_no)
        for _, s in ipairs(masking and marks.streams or {}) do all_marks.streams[#all_marks.streams + 1] = s end
        for _, s in ipairs(marks.partly or {}) do all_marks.partly[#all_marks.partly + 1] = s end
        note_unread(marks.unread)
        all_marks.growing = all_marks.growing or marks.growing
        if #contents > MOST_SCANS and config.sse_set_observability_headers and config.sse_truncation_fail_closed == false then
            -- Truncated AND scanned: the header is true in the sense it claims.
            pcall(kong.response.set_header, "x-prisma-airs-sse-truncated", "true")
        end
        if too_many(config, contents) then
            refused = true
            if scan_gap(config, "the text of the response is too long to be scanned completely") then
                return gap_exit("response too long to scan")
            end
            return
        end
        if #contents == 0 then return end
        local result = scan_leg(config, leg, contents, mask_places(config, contents), ctx.model or airs_ai_model(nil), say_no)
        if result then results[#results + 1] = result else refused = true end
    end

    local mcp_no = function(rpc_id)
        return function(result) return deny_mcp(config, result, rpc_id, "MCP response blocked by security policy.") end
    end
    local say_no
    if mcp then
        local server = server_name(config)
        say_no = mcp_no(ctx.mcp_rpc_id)
        local called = ctx.called or { { method = "" } }
        if #called == 1 then
            -- Everything in the reply belongs to this call: log messages, questions to the client, and answers
            -- under another id. A client may read any of them.
            local contents, marks = plan_mcp_reply(reply, called[1], size, server)
            if not masking then reply, marks.streams = nil, nil end
            scan(contents[1] and contents[1].tool_event and "tool_response" or "response", contents, marks, say_no)
        else
            -- A batch: each answer goes to the call it belongs to, by its id. What fits to none is read, too.
            local groups, rest = {}, { form = reply.form, docs = {}, odd = reply.odd }
            for i = 1, #called do groups[i] = { form = reply.form, docs = {}, odd = {} } end
            for _, doc in ipairs(reply.docs) do
                local id = get(doc.root, "id")
                local key, into = id and id.v and (id.t .. ":" .. id.v), rest
                for k, c in ipairs(called) do if key and c.id == key and not c.skip then into = groups[k]; break end end
                into.docs[#into.docs + 1] = doc
            end
            local plans = {}
            local function plan(group, c, no)
                local contents, marks = plan_mcp_reply(group, c, size, server)
                if not masking then marks.streams = nil end
                plans[#plans + 1] = { contents, marks, no }
            end
            for k, c in ipairs(called) do if #groups[k].docs > 0 then plan(groups[k], c, mcp_no(c.rpc_id)) end end
            if #rest.docs > 0 or #rest.odd > 0 then plan(rest, { method = "" }, say_no) end
            if not masking then groups, rest, reply = nil, nil, nil end
            for _, p in ipairs(plans) do
                scan(p[1][1] and p[1][1].tool_event and "tool_response" or "response", p[1], p[2], p[3])
            end
        end
    else
        say_no = function(result) return deny(config, result, "Response blocked by security policy.", "response") end
        local answered, marks = reply_texts(reply, how, false)
        if not masking then reply, marks.streams = nil, nil end
        local contents = {}
        -- Without the question: it has its verdict, and AIRS would judge (and count) it once more. transaction_id joins the two.
        for i, s in ipairs(pieces(answered, size)) do contents[i] = { response = s } end
        scan("response", contents, marks, say_no)
    end

    -- ---------------------------------------------------------------- masking
    if refused or not masking or #results == 0 then return end
    local body = apply_mask(results, reply.docs, whole, all_marks, how, say_no)
    if body then
        log_debug(config, "The response goes on with masked text.")
        return replace_reply(body, packed)
    end
end

-- LOG PHASE. Kong runs the response phase only for a reply that comes through it and is buffered. If another plugin has
-- answered in place of the backend, or the reply went by for another reason, it leaves a trace here.
function SecurePrismaAIRSHandler:log(config)
    local ctx = kong.ctx.plugin
    if not ctx.passed_on or ctx.reply_seen or config.scan_responses == false then return end
    local ok, source = pcall(kong.response.get_source)
    local _, status = pcall(kong.response.get_status)
    status = tonumber(status) or 0
    -- "error": Kong's own answer. An error status from another plugin: that one has refused the call. 499: the client
    -- has hung up before there was a reply.
    if not ok or source == "error" or (source == "exit" and status >= 400) or status == 499 then return end
    local what = "the reply was never shown to this plugin (" .. (source == "exit" and "another plugin has given it" or "it was not buffered") .. ")"
    kong.log.err("SecurePrismaAIRSHandler: scan gap - " .. what)
    record_gap("scan_gap", what)
end

-- Helpers exposed for the unit tests.
SecurePrismaAIRSHandler._read = {
    json = json, text = text, collector = collector, pieces = pieces, digits = digits,
    looks_technical = looks_technical, is_sse_content_type = is_sse_content_type,
    read_events = read_events, read_reply = read_reply, reply_texts = reply_texts,
    mcp_messages = mcp_messages, is_operator_control_method = is_operator_control_method,
    known_mcp_methods = MCP_KNOWN_METHODS,
    utf8_len = utf8_len, utf8_sub = utf8_sub, verdict_status = verdict_status,
}
SecurePrismaAIRSHandler._mask = {
    judge = judge, new_values = new_values, take_values = take_values, mask_docs = mask_docs, finder = finder,
}

-- The cache key is a security boundary, so its COMPOSITION is tested directly.
-- Driven only through the prompt leg of one config, a suite cannot see a missing
-- leg, tenant or endpoint.
SecurePrismaAIRSHandler._cache = {
    verdict_cache_key = verdict_cache_key,
}

-- The breaker is module-level, i.e. per worker, so a test that opens it leaks
-- into the next one.
SecurePrismaAIRSHandler._breaker = {
    reset = breaker_reset,
}

-- Pure (unit-testable) claim-based profile selection helpers.
SecurePrismaAIRSHandler._profile = {
    get_claim = get_claim,
    resolve = resolve_profile,
}

return SecurePrismaAIRSHandler
