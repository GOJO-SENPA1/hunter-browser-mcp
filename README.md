# hunter-browser-mcp

MCP (stdio) server for browser-driven bug-bounty recon and testing. Runs on Playwright Chromium with no external services or credentials required.

## Tools

- Navigation and page state: `navigate`, `new_tab`, `switch_tab`, `list_tabs`, `close_tab`, `read_page`, `read_html`, `find_text`, `find_forms`, `screenshot`, `scroll`, `wait_for`, `wait_for_navigation`
- Interaction: `click`, `type_text`, `fill_form`, `press_key`, `execute_js`, `evaluate_handle`, `intercept`
- Recon: `mine_js` (endpoints, secrets, routes, XSS sinks, postMessage from page JS), `api_summary` (XHR/fetch inventory: method, path, status, auth)
- Session: `capture_auth` (cookies, storage, decoded JWTs), `cookies`, `storage`
- Traffic: `network_requests`, `network_request_detail`, `network_clear`, `console_logs`, `replay_request` (re-send a captured request with modified headers or without auth)

## Usage

Run directly (stdio MCP server):

```bash
npx -y github:GOJO-SENPA1/hunter-browser-mcp
```

Or as a BugBunny MCP server entry:

- Type: Command
- Command: `npx`
- Arguments:
  ```
  -y
  github:GOJO-SENPA1/hunter-browser-mcp
  ```
- Environment variables: `HUNTER_PERSIST=0`
- Timeout: 600

## Environment

| Variable | Default | Purpose |
|---|---|---|
| `HUNTER_PERSIST=0` | persistent on | Use a fresh ephemeral browser profile per process |
| `HUNTER_HEADED=1` | headless | Launch a visible browser |
| `HUNTER_CDP_URL` | unset | Attach to an existing Chromium CDP endpoint instead of launching |
| `HUNTER_UA` | Chrome 151 UA | Override User-Agent |
| `HUNTER_HOST_RESOLVER_RULES` | empty | Chromium `--host-resolver-rules` value |
| `MAX_NETWORK_BUFFER` | 2000 | Captured request buffer size |
| `MAX_RESPONSE_BODY` | 500000 | Max response body bytes kept for replay/inspection |
