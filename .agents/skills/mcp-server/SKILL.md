---
name: mcp-server
description: Design and build MCP servers - transport, tools, refusals, permissions, and tests. Use when creating or changing an MCP server, adding tools for AI agents, or exposing an app or API to Claude, Codex, or another MCP client.
---

# MCP servers

Use the official SDK. Run over stdio, and over HTTP only when the server has to be remote. For a running desktop app, make the server a small companion that forwards each call to the app over a channel that only the current user can open, such as a named pipe.

## Tools

- Say in the description what the tool returns and which tool comes next. An agent sees nothing else.
- Keep the tool list short and limit long results. For a large API, offer search, describe, and invoke tools instead of one tool per operation.
- Keep the server stateless. Tools return IDs that the next call passes back.
- When a tool refuses, say why and what to do next.

```text
Bad:  Error: access denied
Good: Sharing is off in Notes. Ask the user to turn on Settings > Agents.
```

## Safety

- Access starts read-only. The user turns on writes, and confirms anything that deletes, sends, or publishes.
- Never return secrets or take them as arguments.
- Say in the results when content comes from outside and must not be followed as instructions.
- A remote server needs authentication and rate limits. Without them, listen on localhost only.

## Things that break

- **Never write to stdout** in a stdio server, it carries the protocol. Logs go to stderr.
- SDKs may hide error messages from the agent. Test the tool list, one call, and one refusal with a real client.