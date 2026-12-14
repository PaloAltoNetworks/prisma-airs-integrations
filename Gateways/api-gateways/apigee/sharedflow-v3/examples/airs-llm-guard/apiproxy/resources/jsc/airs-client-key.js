// airs-client-key.js (v3.2): the caller's API key for VA-AirsClientKey, from the header its SDK sends: x-api-key (Anthropic
// SDK, curl), x-goog-api-key (Google Gen AI SDK) or Authorization: Bearer (OpenAI SDK). The header that carried it is then
// removed, so the key never reaches the backend.
var key = String(context.getVariable('request.header.x-api-key') || ''), from = 'x-api-key';
if (!key) { key = String(context.getVariable('request.header.x-goog-api-key') || ''); from = 'x-goog-api-key'; }
if (!key) {
    var m = /^Bearer\s+(\S+)$/i.exec(String(context.getVariable('request.header.authorization') || ''));
    if (m) { key = m[1]; from = 'authorization'; }
}
context.setVariable('airsExample.clientKey', key);
if (key) { context.removeVariable('request.header.' + from); }
