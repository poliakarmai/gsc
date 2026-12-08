# GSC MCP Server — Dockerfile for registry discovery (Glama, Smithery)
# The canonical image is ghcr.io/poliakarmai/gsc-scanner.
# This Dockerfile wraps it for registry crawlers that expect a buildable repo.

FROM ghcr.io/poliakarmai/gsc-scanner@sha256:cb53f8748a8825acd98a07aa26242d1c28dd2a0c753ff9f0a7d15bda634f107d

# Default MCP server entrypoint — override GSC_MCP_TOKEN at runtime
ENV GSC_MCP_TOKEN=""
ENV GSC_ALLOWED_ROOTS="/data"

EXPOSE 8001

ENTRYPOINT ["gsc-scanner", "mcp", "--transport", "http", "--host", "0.0.0.0", "--port", "8001"]