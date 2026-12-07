# CitePeel GEO & AI Citation MCP — Automated Agent Installation Guide

CitePeel is a hosted **Remote Streamable HTTP MCP Server** (`https://citepeel.com/mcp`, Official MCP Registry ID: `com.citepeel/citepeel`). **No local cloning, npm install, build step, or API key is required** for the 6 core read-only GEO diagnostic tools.

## 1. Cline (`cline_mcp_settings.json`)

Add `"citepeel"` under `"mcpServers"` using Streamable HTTP (`streamableHttp` / `url`):

```json
{
  "mcpServers": {
    "citepeel": {
      "type": "streamableHttp",
      "url": "https://citepeel.com/mcp",
      "disabled": false,
      "autoApprove": [
        "check_my_geo_gap",
        "list_cited_pages",
        "get_citation_signals",
        "scan_offsite_consensus",
        "check_serp_and_competitor_gap",
        "get_winner_playbook"
      ]
    }
  }
}
```

## 2. Claude Code

```bash
claude mcp add --transport http citepeel https://citepeel.com/mcp
```

## 3. Cursor / Windsurf (`mcp.json`)

```json
{
  "mcpServers": {
    "citepeel": {
      "url": "https://citepeel.com/mcp"
    }
  }
}
```

## 4. Verification Smoke Test

Call `get_winner_playbook` with `{"target": "posthog.com"}` or `check_my_geo_gap` with `{"url": "https://posthog.com/pricing"}` to confirm live connectivity.
