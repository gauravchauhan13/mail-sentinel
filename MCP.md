# Mail Sentinel MCP server

The [stdio server](backend/app/mcp_server.py) exposes eight tools to one trusted local MCP host. It binds to one mailbox at startup. The host can read sanitized message data. Only connect hosts you trust with that data.

## Run a synthetic session

Follow the native installation in [README](README.md). In the backend directory, activate the virtual environment and start the server through your host's stdio transport. A manual launch waits for MCP protocol messages on stdin.

```sh
python -m app.mcp_server --bootstrap-mock
```

Set the host's working directory to the absolute backend directory and use the Python executable from that environment. Use an absolute SQLite URL shared with the dashboard if your host runs from a different directory. Example configuration for a host that supports a working directory follows.

```json
{
  "mcpServers": {
    "mail-sentinel": {
      "command": "/absolute/path/to/backend/.venv/bin/python",
      "cwd": "/absolute/path/to/backend",
      "args": ["-m", "app.mcp_server", "--bootstrap-mock"],
      "env": {"MOCK_MODE":"true","LLM_PROVIDER":"mock","USE_FAKE_REDIS":"true"}
    }
  }
}
```

On Windows use the virtual environment's Scripts/python.exe. Ask the host to find the mock meeting invitation, read it and propose a short reply. Inspect the item in Approvals using the dashboard connected to the same database. Reject it and check the audit trail. The tool list deliberately contains no approve, execute or send operation.

### Tool Reference

All 8 MCP tools enforce bounded payloads (`25` max search/list results, `500` character snippet limit, `20,000` character email body limit, and `60,000` character thread aggregate limit) and never execute external email sends or calendar mutations directly.

| Tool | Mode | Purpose & Behavior | Response Limits |
| :--- | :--- | :--- | :--- |
| `search_emails` | Read-only | Search synced/account emails by query filter and return sanitized metadata and snippets. | Up to `25` results; `500` chars per snippet |
| `read_email` | Read-only | Fetch and sanitize a single email message with untrusted-content framing. | `20,000` chars max body |
| `list_threads` | Read-only | List conversation threads with subject, participants, and short previews. | Up to `25` results; `500` chars per snippet |
| `read_thread` | Read-only | Read ordered messages across a conversation thread with sanitized bodies. | `60,000` chars max aggregate thread text (`20,000` chars per message body) |
| `extract_action_items` | Read-only | Run side-effect-free prompt-isolated triage/extraction on an email (`email_id`) to surface existing and extracted structured tasks. | `20,000` chars max email input; blocked on suspected injection |
| `list_pending_approvals` | Read-only | Inspect queued `pending` HITL approval requests awaiting user confirmation. | Up to `25` results |
| `propose_email_reply` | Pending-approval-only | Validate reply draft through the policy gate and create a `pending` approval item (never sends immediately). | Queues proposal for HITL review; `20,000` chars max body |
| `propose_calendar_event` | Pending-approval-only | Validate event details through the policy gate and create a `pending` approval item (never creates event immediately). | Queues proposal for HITL review |


## Trust boundary

For a dedicated local database you can pass `--account-id` or `--account-email` instead of mock bootstrap. Account selection is a local operator decision. A web sign-in does not authenticate a stdio client. Do not expose this command as a public service or give untrusted users shell or database access. Keep the standalone demo separate from a shared Google deployment.

The [tool service](backend/app/services/mcp_tools.py) limits results and checks proposals. Screening is heuristic and may miss malicious instructions. Review recipients, message content and times before making any decision.
