"""
Example: keep your own AgentCore Gateway interceptor and add the Prisma AIRS scan around it with wrap().

A gateway holds one REQUEST and one RESPONSE interceptor. When yours already holds them (authorization, token
exchange, header rewriting), deploy this handler in its place: put prisma_airs_gateway.py next to this file and give
the function the PRISMA_AIRS_* settings. Then

    REQUEST   Prisma AIRS scans the client's request first; your code runs only if it passes (masked, when masking
              is on), and what your code adds is never sent to Prisma AIRS
    RESPONSE  Prisma AIRS scans the target's answer before your code sees or changes it
    always    your own block stays a block; an exception in your code, or an output the gateway would not accept,
              blocks the call

Here the customer interceptor denies one tool to every caller.
"""
from prisma_airs_gateway import wrap

DENIED_TOOL = "example-tools___data_rows"


def my_interceptor(event, context):
    mcp = event["mcp"]
    response = mcp.get("gatewayResponse")
    if response is not None:
        return {"interceptorOutputVersion": "1.0",
                "mcp": {"transformedGatewayResponse": {"statusCode": response.get("statusCode", 200),
                                                       "body": response.get("body")}}}
    body = mcp["gatewayRequest"]["body"]
    params = body.get("params") if isinstance(body, dict) else None
    if isinstance(params, dict) and body.get("method") == "tools/call" and params.get("name") == DENIED_TOOL:
        denied = {"jsonrpc": "2.0", "id": body.get("id"),
                  "error": {"code": -31001, "message": "This tool is not available to you."}}
        return {"interceptorOutputVersion": "1.0",
                "mcp": {"transformedGatewayResponse": {"statusCode": 200, "body": denied}}}
    return {"interceptorOutputVersion": "1.0", "mcp": {"transformedGatewayRequest": {"body": body}}}


handler = wrap(my_interceptor)
