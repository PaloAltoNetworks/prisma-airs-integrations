# A ContextForge image with the Prisma AIRS plugin built in, instead of mounting the folder at run time.
# Build from the folder that holds prisma_airs/ and config/:   docker build -f examples/Dockerfile -t contextforge-airs .
# Then run it with your usual ContextForge settings plus config/gateway.env.example (the key from your secret store).
FROM ghcr.io/ibm/mcp-context-forge:v1.1.3@sha256:527b7e267387f8631d45380fcfec4a25f88e4b5a1a160ec80a1f3a8784f59c0f
COPY prisma_airs /app/plugins/prisma_airs
COPY config/prisma-airs.yaml /app/config/prisma-airs.yaml
ENV PLUGINS_ENABLED=true \
    PLUGINS_CONFIG_FILE=/app/config/prisma-airs.yaml \
    PLUGINS_FAIL_ON_PLUGIN_ERROR=true \
    LLMCHAT_ENABLED=false
