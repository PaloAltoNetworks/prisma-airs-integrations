# API Gateways

Prisma AIRS integrations that run inside API gateways.

## IMPORTANT

The contents of this repository are community examples and reference implementations, supported as best effort by Palo Alto Networks. They are intended as starting points to illustrate integration patterns — review, adapt, and validate them for your own environment before any production use.

| Gateway | Folder | What it scans |
|---|---|---|
| Azure API Management | [azure-apim/](azure-apim/) | AI traffic, through a policy fragment in an Azure API Management AI gateway policy |
| Google Apigee X | [apigee/](apigee/) | Prompts, replies, tool calls and MCP, through the v3 SharedFlow (`sharedflow-v3/`); V2, frozen, stays in `sharedflow/` |
| IBM DataPower Gateway, API Connect, DataPower Nano Gateway and ContextForge | [ibm/](ibm/) | Prompts, replies, tool calls, tool results and MCP, through GatewayScript in DataPower and in API Connect's DataPower API Gateway; OpenAI-compatible chat completions through LuaScript on the Nano Gateway (tested offline only); MCP tool calls, prompts and resources through a ContextForge plugin |
| Kong Gateway | [kong/](kong/) | AI/LLM traffic, through Kong custom plugins (v1, v2 and v3) |
| KrakenD Community Edition | [krakend/](krakend/) | Prompts, replies, tool calls and tool results of OpenAI-compatible chat completions, through two Lua steps in KrakenD's free `modifier/lua-proxy` (no Enterprise licence); streaming requests are refused |
| MuleSoft Omni Gateway | [mulesoft/](mulesoft/) | Prompts, replies and MCP traffic on plain API instances, with the same custom policy as MuleSoft AI Gateway |

The top-level folders (`Google/`, `Kong/`, `Microsoft/`) remain the source of truth for now; `kong/` and `azure-apim/` here are copies of them. `apigee/` is no longer a copy: it adds the v3 SharedFlow and retires V1 and V2's experimental stream proxy, which `Google/apigee/` still holds. `ibm/` and `krakend/` live only here. `mulesoft/` points to the policy in `ai-gateways/mulesoft/`.
