FROM python:3.13-slim
WORKDIR /app
COPY geo_probe.py ./
COPY geo_probe_mcp ./geo_probe_mcp
USER nobody
CMD ["python", "-m", "geo_probe_mcp.mcp_server"]
