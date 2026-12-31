# Prisma AIRS Integrations

Example integrations and reference implementations demonstrating how Palo Alto Networks Prisma AIRS (AI Runtime Security) can be used with third-party platforms.

> **_IMPORTANT_**

> The contents of this repository are **community examples and reference implementations**, supported as best effort by Palo Alto Networks. They are intended as starting points to illustrate integration patterns — review, adapt, and validate them for your own environment before any production use.

## Overview

Prisma AIRS provides inline security for AI applications, scanning prompts, responses, and tool interactions in real-time. It detects threats like prompt injection, sensitive data exposure, malicious URLs, and toxic content before they impact your AI workflows.

> For detection categories and use cases, see the [Prisma AIRS documentation](https://pan.dev/prisma-airs/api/airuntimesecurity/usecases/).

This repository collects example configurations, sample code, and reference patterns showing how Prisma AIRS can be embedded into AI gateways, LLM proxies, coding assistants, and automation platforms.

## Example Coverage Matrix

| Integration | Category | Prompt | Response | Streaming | Pre-tool | Post-tool | 
|-------------|----------|:------:|:--------:|:---------:|:--------:|:---------:|
| [Anthropic (Hooks)](./Anthropic/claude-code-hooks/) | AI Coding Assistant | ✅ | ❌ | ❌ | ✅ | ✅ |
| [Anthropic (MCP)](./Anthropic/claude-code-mcp/) | AI Coding Assistant | ✅ | ✅ | ❌ | ❌ | ❌ |
| [Anthropic (Skill)](./Anthropic/claude-code-skill/) | AI Coding Assistant | ✅ | ✅ | ❌ | ❌ | ❌ |
| [OpenAI (Codex Hooks)](./OpenAI/codex-hooks/) | AI Coding Assistant | ✅ | ⚠️ | ❌ | ✅ | ✅ |
| [Hooks: Claude Code](./Hooks/ClaudeCode/) | AI Coding Assistant | ✅ | ⚠️ | ⚠️ | ✅ | ✅ |
| [Hooks: Codex](./Hooks/Codex/) | AI Coding Assistant | ✅ | ✅ | ❌ | ✅ | ✅ |
| [Hooks: Cursor](./Hooks/Cursor/) | AI Coding Assistant | ⚠️ | ❌ | ❌ | ✅ | ⚠️ |
| [Hooks: Cline](./Hooks/Cline/) | AI Coding Assistant | ✅ | ✅ | ❌ | ✅ | ✅ |
| [Hooks: Devin](./Hooks/Devin/) | AI Coding Assistant | ⚠️ | ❌ | ❌ | ✅ | ⚠️ |
| [Hooks: Gemini CLI](./Hooks/GeminiCLI/) | AI Coding Assistant | ✅ | ⚠️ | ❌ | ✅ | ✅ |
| [Hooks: Grok Build](./Hooks/GrokBuild/) | AI Coding Assistant | ✅ | ⚠️ | ❌ | ✅ | ⚠️ |
| [Microsoft (Azure APIM)](./Microsoft/azure-apim/) | API Gateway | ✅ | ✅ | ✅ | ❌ | ✅ |
| [Google (Apigee V1, legacy)](./Google/apigee/): superseded by [v3](./Gateways/api-gateways/apigee/sharedflow-v3/), frozen | API Gateway | ✅ | ✅ | ❌ | ❌ | ❌ |
| [Google (Apigee SharedFlow V2, legacy)](./Google/apigee/sharedflow/): superseded by [v3](./Gateways/api-gateways/apigee/sharedflow-v3/), frozen | API Gateway | ✅ | ✅ | ❌ | ❌ | ❌ |
| [Google (Apigee SharedFlow v3)](./Gateways/api-gateways/apigee/sharedflow-v3/) | API Gateway | ✅ | ✅ | ⚠️ | ✅ | ✅ |
| [Kong (Custom Plugin v1)](./Kong/custom-plugin/) | API Gateway | ✅ | ✅ | ❌ | ❌ | ❌ |
| [Kong (Custom Plugin v2 — MCP + buffered SSE)](./Kong/custom-plugin-v2/) | API Gateway | ✅ | ✅ | ✅ | ✅ | ✅ |
| [Kong (Custom Plugin v3)](./Kong/custom-plugin-v3/) | API Gateway | ✅ | ✅ | ⚠️ | ✅ | ✅ |
| [Kong (Request Callout)](./Kong/request-callout/) | API Gateway | ✅ | ❌ | ❌ | ❌ | ❌ |
| [Kong (AI Gateway 2.x Policies)](./Kong/ai-gateway/) | API Gateway | ✅ | ✅ | ❌ | ⚠️ | ❌ |
| [MuleSoft (AI Gateway Custom Policy — LLM + MCP)](./Gateways/ai-gateways/mulesoft/custom-policy/) | AI Gateway | ✅ | ✅ | ⚠️ | ✅ | ⚠️ |
| [MuleSoft (API Gateway — plain API instances)](./Gateways/api-gateways/mulesoft/) | API Gateway | ✅ | ✅ | ⚠️ | ✅ | ⚠️ |
| [KrakenD (Community Edition)](./Gateways/api-gateways/krakend/) | API Gateway | ✅ | ✅ | ❌ | ✅ | ✅ |
| [IBM (DataPower Gateway)](./Gateways/api-gateways/ibm/datapower/) | API Gateway | ✅ | ✅ | ⚠️ | ✅ | ✅ |
| [IBM (API Connect on DataPower API Gateway)](./Gateways/api-gateways/ibm/api-connect/) | API Gateway | ✅ | ✅ | ⚠️ | ✅ | ✅ |
| [IBM (DataPower Nano Gateway, tested offline only)](./Gateways/api-gateways/ibm/nano/) | API Gateway | ✅ | ✅ | ❌ | ✅ | ✅ |
| [IBM (ContextForge MCP gateway)](./Gateways/api-gateways/ibm/contextforge/) | AI Gateway | ⚠️ | ⚠️ | ⚠️ | ✅ | ✅ |
| [Databricks (Unity AI Gateway: Python Policy, App and AWS Adapters)](./Gateways/ai-gateways/databricks/) | AI Gateway | ✅ | ✅ | ⚠️ | ✅ | ✅ |
| [LiteLLM](./LiteLLM/) | AI Gateway | ✅ | ✅ | ⚠️ | ✅ | ❌ |
| [Bifrost](./Bifrost/) | AI Gateway | ✅ | ✅ | ⚠️ | ❌ | ❌ |
| [n8n](./n8n/) | Workflow Automation | ✅ | ✅ | ❌ | ❌ | ❌ |
| [TrueFoundry](./TrueFoundry/) | AI Gateway | ✅ | ✅ | ⚠️ | ❌ | ❌ |
| [AWS (Lambda Decorator)](./AWS/lambda-decorator/) | Serverless Compute | ✅ | ✅ | ❌ | ⚠️ | ⚠️ |
| [AWS (Bedrock SDK Hooks — Python · Node.js · Java · Go)](./AWS/bedrock-sdk-hooks/) | AI SDK | ✅ | ✅ | ⚠️ | ✅ | ⚠️ |
| [AWS (Bedrock AgentCore)](./AWS/bedrock-agentcore/) | Agent Runtime | ✅ | ✅ | ⚠️ | ✅ | ✅ |
| [AWS (Strands Agents)](./AWS/strands-agents/) | Agent Framework | ✅ | ⚠️ | ⚠️ | ✅ | ✅ |
| [AWS (Bedrock AgentCore Gateway)](./AWS/bedrock-agentcore-gateway/) | AI Gateway | ✅ | ✅ | ✅ | ✅ | ✅ |
| [GitHub (Actions)](./GitHub/github-actions/) | CI/CD Pipeline | N/A | N/A | N/A | N/A | N/A |
| [Jenkins (Pipeline)](./Jenkins/declarative-pipeline/) | CI/CD Pipeline | N/A | N/A | N/A | N/A | N/A |

**Legend:** ✅ Full support | ⚠️ Partial support | ❌ Not supported

> **_NOTE_**
> In order to scan streamed responses via gateway integrations, the LLM response must be buffered at the gateway (then scanned by AIRS) before being forwarded to the downstream application.

**N/A** — [GitHub Actions](./GitHub/github-actions/) uses Prisma AIRS **Model Security** (pre-deployment model file scanning), not AI Runtime Security. See the [integration README](./GitHub/github-actions/) for model scanning coverage.

**N/A** — [Jenkins](./Jenkins/declarative-pipeline/) uses Prisma AIRS **Model Security** (pre-deployment model file scanning), not AI Runtime Security. See the [integration README](./Jenkins/declarative-pipeline/) for model scanning coverage.

---

## Key Concepts

* **AI Runtime Security (AIRS):** Inline security that scans AI traffic in real-time, detecting prompt injection, data leakage, malicious code, and policy violations.
* **Strata Cloud Manager:** Management interface for configuring Prisma AIRS security profiles and generating API keys.
* **Security Profile:** Configuration that defines detection rules and actions (block, allow, alert) for scanned content.
* **Guardrail:** Security control in a partner platform that invokes Prisma AIRS to scan and validate AI requests/responses.

## Resources

* [Prisma AIRS Developer Documentation](https://pan.dev/airs)
* [Prisma AIRS Administrator Guide](https://docs.paloaltonetworks.com/ai-runtime-security/administration/prisma-airs-overview)
