# GSC MCP Server — Dockerfile for registry discovery (Glama, Smithery)
# The canonical image is ghcr.io/poliakarmai/gsc-scanner.
# This Dockerfile wraps it for registry crawlers that expect a buildable repo.

FROM ghcr.io/poliakarmai/gsc-scanner@sha256:1f634d12816bacc828036bb2b9e73497b89c5c7382719bfffa6f99cbeb0eb11e

# Default MCP server entrypoint — override GSC_MCP_TOKEN at runtime
ENV GSC_MCP_TOKEN=""
ENV GSC_ALLOWED_ROOTS="/data"

EXPOSE 8001

ENTRYPOINT ["gsc-scanner", "mcp", "--transport", "http", "--host", "0.0.0.0", "--port", "8001"]