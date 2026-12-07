# GSC MCP Server — Dockerfile for registry discovery (Glama, Smithery)
# The canonical image is ghcr.io/poliakarmai/gsc-scanner.
# This Dockerfile wraps it for registry crawlers that expect a buildable repo.

FROM ghcr.io/poliakarmai/gsc-scanner@sha256:d56381e83e300dcbca06ad17475d877a648a0f59263f45330da9d7d4c4c3bf05

# Default MCP server entrypoint — override GSC_MCP_TOKEN at runtime
ENV GSC_MCP_TOKEN=""
ENV GSC_ALLOWED_ROOTS="/data"

EXPOSE 8001

ENTRYPOINT ["gsc-scanner", "mcp", "--transport", "http", "--host", "0.0.0.0", "--port", "8001"]