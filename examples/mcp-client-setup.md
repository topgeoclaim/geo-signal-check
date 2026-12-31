# Claude Desktop & Cursor MCP Setup (`geo_probe_mcp`)

Connect the zero-dependency, read-only `geo_probe_mcp` stdio server to Claude Desktop or Cursor using a local checkout of this repository.

## Minimal Configuration

Replace `/path/to/geo-signal-check` with the path to your local clone (use `python` instead of `python3` if that is your Python 3.10+ command). No API keys or secrets are required.

```json
{
  "mcpServers": {
    "geo-signal-check": {
      "command": "python3",
      "args": [
        "/path/to/geo-signal-check/geo_probe_mcp/mcp_server.py"
      ]
    }
  }
}
```

- **Claude Desktop:** paste this into `claude_desktop_config.json` and restart Claude Desktop.
- **Cursor:** add this to `.cursor/mcp.json` (project-level) or your global Cursor MCP settings and reload the MCP server list.

The server runs over `stdio` and exposes a single read-only tool: `inspect_geo_signals(url)`.

## Sample Prompts

Once connected, you can run these prompts immediately against any public URL:

1. **Quick readability audit:**
   > Use `inspect_geo_signals` to audit `https://example.com` and summarize what it reports for `robots.txt` AI crawler rules, `llms.txt`, `sitemap.xml`, meta description, and JSON-LD.

2. **Actionable checklist of gaps:**
   > Run `inspect_geo_signals` on `https://example.com` and turn the missing or blocked signals into a prioritized fix checklist. Note that `technical_readiness_score` is a rule count, not a ranking or citation guarantee.

3. **Compare two public sites:**
   > Call `inspect_geo_signals` on `https://example.com` and `https://example.org`, then compare their observable signals side by side in a short table.

## Notes

- Requests go directly from your machine to the public target URL with query strings, fragments, and embedded credentials stripped.
- Do not pass private, internal, or authenticated URLs.
