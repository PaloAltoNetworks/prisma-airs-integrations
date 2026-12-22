# Prisma AIRS for IBM API Gateways

Prisma AIRS integrations that run inside IBM's gateways. Each folder stands on its own: its README, the code, and its
tests.

## IMPORTANT

The contents of this repository are community examples and reference implementations, supported as best effort by Palo Alto Networks. They are intended as starting points to illustrate integration patterns — review, adapt, and validate them for your own environment before any production use.

## Which one

| Gateway | Folder | What it scans | Tested |
|---|---|---|---|
| IBM DataPower Gateway | [datapower/](datapower/) | Prompts, replies (streamed and not) and tool calls, through GatewayScript actions in a Multi-Protocol Gateway: Amazon Bedrock (Converse, InvokeModel, and Bedrock's Anthropic Messages and OpenAI-compatible APIs), OpenAI, Anthropic and Gemini, and MCP | Live, on DataPower `IDG.11.0.0.2sr2` with Amazon Bedrock and an MCP server |
| IBM API Connect, on the DataPower API Gateway | [api-connect/](api-connect/) | The same scanning as one user-defined policy, `prisma-airs`: steps in an API's assembly, global pre-request and post-response policies, or around an OpenAI-format AI API's `openai-invoke` | Live on the same DataPower's API Gateway, configured directly; not inside an API Connect |
| IBM DataPower Nano Gateway (API Connect v12) | [nano/](nano/) | Prompts and replies of OpenAI-compatible chat completions, through two LuaScript steps in an API's policy sequence, built as IBM API Studio resources | Offline only, not yet on a live Nano Gateway |
| IBM ContextForge (MCP gateway) | [contextforge/](contextforge/) | MCP tool calls (the arguments, the result and the tool's definition), prompts and resources, through a plugin that runs inside the gateway, for the MCP servers and REST tools behind it | Live, on ContextForge 1.1.1 and 1.1.3 |

- **What was measured, and where:** `VERIFICATION.md` in each folder.
- **Testing on your own installation:** [api-connect/ACCEPTANCE.md](api-connect/ACCEPTANCE.md) and
  [nano/ACCEPTANCE.md](nano/ACCEPTANCE.md) are checklists for the steps that weren't run here.

## Prerequisites

- **All of them:** a Prisma AIRS API key and an AI security profile from Strata Cloud Manager, and outbound HTTPS from the
  gateway to your region's Prisma AIRS host.
- **DataPower:** the REST management interface switched on; bash, curl and jq on the machine that runs `deploy.sh`.
- **API Connect:** the DataPower API Gateway (API Connect v10, or v12 Premium or software), and Python 3 to build the policy.
- **Nano Gateway:** API Connect v12 with a DataPower Nano Gateway, IBM API Studio, and Python 3 to build the resources.
- **ContextForge:** IBM's image, with the gateway settings in `contextforge/config/gateway.env.example`.
