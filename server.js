#!/usr/bin/env node
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { ListToolsRequestSchema, CallToolRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { chromium } from 'playwright';
import { writeFileSync, mkdirSync } from 'fs';
import { join } from 'path';
import { homedir } from 'os';

const MAX_NETWORK_BUFFER = parseInt(process.env.MAX_NETWORK_BUFFER || '2000');
const MAX_CONSOLE_BUFFER = parseInt(process.env.MAX_CONSOLE_BUFFER || '500');
const MAX_RESPONSE_BODY = parseInt(process.env.MAX_RESPONSE_BODY || '500000');
const EVIDENCE_DIR = join(homedir(), 'hunting', 'evidence');
const BROWSER_PROFILE = join(homedir(), '.hunter-browser-profile');

let browser = null;
let context = null;
let activePage = null;
const networkCapture = [];
const consoleMessages = [];
let requestIdCounter = 0;

// Launch modes (env-driven, so methodology and tool stay aligned):
//   HUNTER_CDP_URL   attach to an already-running real Chrome (e.g. http://127.0.0.1:9222)
//                    -> use for WAF'd/bot-walled targets. Never headless there. (CLAUDE.md 6.2)
//   HUNTER_HEADED=1  launch a visible browser instead of headless
//   HUNTER_PERSIST=0 disable the persistent profile (default: ON, logins survive restarts)
const CDP_URL = process.env.HUNTER_CDP_URL || '';
const HEADED = process.env.HUNTER_HEADED === '1';
const PERSIST = process.env.HUNTER_PERSIST !== '0';
const UA = process.env.HUNTER_UA ||
  'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36';
let launchMode = 'headless';

function contextAlive() {
  if (!context) return false;
  try { context.pages(); return true; } catch { return false; }
}

async function ensureBrowser() {
  // Reuse a live session. For CDP/plain launch `browser` tracks liveness;
  // for a persistent context `browser` may be null, so fall back to the context.
  if (browser?.isConnected?.()) return browser;
  if (!browser && contextAlive()) return context;
  // ATG target (Sep 2026): local DNS sinkholes atg.se; map ATG hosts to their real IPs + DoH fallback.
  const DEFAULT_HOST_RESOLVER_RULES = "";
  const HOST_RESOLVER_RULES = process.env.HUNTER_HOST_RESOLVER_RULES || DEFAULT_HOST_RESOLVER_RULES;
  const launchArgs = [
    '--no-first-run',
    '--disable-blink-features=AutomationControlled',
    '--disable-features=IsolateOrigins,site-per-process',
    ...(HOST_RESOLVER_RULES ? [`--host-resolver-rules=${HOST_RESOLVER_RULES}`] : []),
    '--enable-features=DnsOverHttps',
    '--dns-over-https-templates=https://cloudflare-dns.com/dns-query',
    '--dns-over-https-mode=secure',
  ];

  if (CDP_URL) {
    // Attach to a real Chrome the user launched with --remote-debugging-port.
    // Bypasses bot-walls/Turnstile because webdriver=false on a real profile.
    browser = await chromium.connectOverCDP(CDP_URL);
    context = browser.contexts()[0] || await browser.newContext();
    launchMode = `cdp:${CDP_URL}`;
    browser.on('disconnected', () => { browser = null; context = null; activePage = null; });
    return browser;
  }

  if (PERSIST) {
    // Persistent profile: cookies/logins survive server restarts ("you already have accounts").
    mkdirSync(BROWSER_PROFILE, { recursive: true });
    context = await chromium.launchPersistentContext(BROWSER_PROFILE, {
      headless: !HEADED,
      viewport: { width: 1440, height: 900 },
      userAgent: UA,
      args: launchArgs,
    });
    browser = context.browser();
    launchMode = HEADED ? 'headed+persistent' : 'headless+persistent';
    context.on('close', () => { browser = null; context = null; activePage = null; });
    if (browser) browser.on('disconnected', () => { browser = null; context = null; activePage = null; });
    return browser || context;
  }

  browser = await chromium.launch({ headless: !HEADED, args: launchArgs });
  context = browser.contexts()[0] || await browser.newContext({
    viewport: { width: 1440, height: 900 },
    userAgent: UA,
  });
  launchMode = HEADED ? 'headed' : 'headless';
  browser.on('disconnected', () => { browser = null; context = null; activePage = null; });
  return browser;
}

async function ensurePage() {
  await ensureBrowser();
  if (activePage && !activePage.isClosed()) return activePage;
  const pages = context.pages();
  activePage = pages[0] || await context.newPage();
  setupCapture(activePage);
  return activePage;
}

function setupCapture(page) {
  if (page._hunterCaptured) return;
  page._hunterCaptured = true;

  page.on('request', (req) => {
    const entry = {
      id: requestIdCounter++,
      url: req.url(),
      method: req.method(),
      headers: req.headers(),
      postData: req.postData() || null,
      timestamp: Date.now() / 1000,
      resourceType: req.resourceType(),
      response: null,
    };
    req._hunterEntry = entry;
    networkCapture.push(entry);
    if (networkCapture.length > MAX_NETWORK_BUFFER) networkCapture.shift();
  });

  page.on('response', async (res) => {
    const req = res.request();
    const entry = req._hunterEntry;
    if (!entry) return;
    const mime = res.headers()['content-type'] || '';
    const isText = /json|text|javascript|xml|html|css/i.test(mime);
    let body = null;
    if (isText) {
      try {
        body = await res.text();
        if (body.length > MAX_RESPONSE_BODY) body = body.substring(0, MAX_RESPONSE_BODY);
      } catch {}
    }
    entry.response = {
      status: res.status(),
      statusText: res.statusText(),
      headers: res.headers(),
      mimeType: mime,
      url: res.url(),
      body,
    };
  });

  page.on('console', (msg) => {
    consoleMessages.push({
      level: msg.type(),
      text: msg.text(),
      url: page.url(),
      timestamp: Date.now(),
    });
    if (consoleMessages.length > MAX_CONSOLE_BUFFER) consoleMessages.shift();
  });

  page.on('pageerror', (err) => {
    consoleMessages.push({
      level: 'error',
      text: `PageError: ${err.message}`,
      url: page.url(),
      timestamp: Date.now(),
    });
    if (consoleMessages.length > MAX_CONSOLE_BUFFER) consoleMessages.shift();
  });
}

function mineJavaScript(jsEntries) {
  const endpoints = [];
  const secrets = [];
  const routes = [];
  const hostnames = new Set();
  const sinks = [];
  const postMessageHandlers = [];

  const endpointPatterns = [
    /(?:fetch|axios|http|ajax|get|post|put|delete|patch)\s*\(\s*[`'"](\/[^`'"]{2,})[`'"]/gi,
    /(?:url|endpoint|path|api|href|action|src)\s*[:=]\s*[`'"](\/[^`'"]{2,})[`'"]/gi,
    /["'](\/api\/[^"']{2,})["']/gi,
    /["'](\/v[0-9]+\/[^"']{2,})["']/gi,
    /["'](\/graphql[^"']*)["']/gi,
    /["'](\/rest\/[^"']{2,})["']/gi,
    /["'](\/internal\/[^"']{2,})["']/gi,
    /["'](\/admin\/[^"']{2,})["']/gi,
    /["'](\/auth\/[^"']{2,})["']/gi,
    /["'](\/oauth[^"']*)["']/gi,
    /["'](\/webhook[^"']*)["']/gi,
    /["'](https?:\/\/[^"'\s]{5,})["']/gi,
  ];

  const secretPatterns = [
    { type: 'aws_key', pattern: /(?:AKIA|ABIA|ACCA|ASIA)[A-Z0-9]{16}/g },
    { type: 'google_api', pattern: /AIza[A-Za-z0-9_-]{35}/g },
    { type: 'aws_appsync', pattern: /da2-[a-z0-9]{26}/g },
    { type: 'github_token', pattern: /gh[pousr]_[A-Za-z0-9_]{36,}/g },
    { type: 'slack_token', pattern: /xox[baprs]-[A-Za-z0-9-]{10,}/g },
    { type: 'stripe_key', pattern: /(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}/g },
    { type: 'jwt', pattern: /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g },
    { type: 'private_key', pattern: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g },
    { type: 'bearer_token', pattern: /[Bb]earer\s+[A-Za-z0-9_\-.]{20,}/g },
    { type: 'api_key', pattern: /(?:api[_-]?key|apikey|api[_-]?secret|api[_-]?token)\s*[:=]\s*["']([^"']{8,})["']/gi },
    { type: 'password', pattern: /(?:password|passwd|pwd|secret)\s*[:=]\s*["']([^"']{4,})["']/gi },
    // AWS regions only, so we don't flag every "en-us-1_Foo"-shaped string.
    { type: 'cognito_pool', pattern: /(?:us|eu|ap|sa|ca|me|af)-(?:north|south|east|west|central|northeast|southeast|northwest|southwest)-[0-9]_[A-Za-z0-9]{8,}/g },
    { type: 'cognito_identity', pattern: /(?:us|eu|ap|sa|ca|me|af)-(?:north|south|east|west|central|northeast|southeast|northwest|southwest)-[0-9]:[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}/g },
  ];

  const routePatterns = [
    /path\s*:\s*["']([^"']+)["']/gi,
    /Route\s+(?:exact\s+)?path=["']([^"']+)["']/gi,
    /component\s*:\s*["']([^"']+)["'].*?path\s*:\s*["']([^"']+)["']/gi,
    /navigate\s*\(\s*["']([^"']+)["']/gi,
    /to\s*[:=]\s*["']([^"']+)["']/gi,
  ];

  const hostnamePattern = /["']((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:com|net|org|io|dev|app|internal|local|svc|cloud|aws|azure)[^"']*?)["']/gi;

  const sinkPatterns = [
    { type: 'innerHTML', pattern: /\.innerHTML\s*=/g },
    { type: 'document.write', pattern: /document\.write\s*\(/g },
    { type: 'eval', pattern: /\beval\s*\(/g },
    { type: 'Function', pattern: /new\s+Function\s*\(/g },
    { type: 'dangerouslySetInnerHTML', pattern: /dangerouslySetInnerHTML/g },
    { type: 'bypassSecurityTrust', pattern: /bypassSecurityTrust/g },
    { type: 'href_javascript', pattern: /\.href\s*=\s*.*javascript:/g },
    { type: 'document.domain', pattern: /document\.domain\s*=/g },
  ];

  const postMessagePattern = /addEventListener\s*\(\s*["']message["'][^)]*\)/g;
  const originCheckPattern = /(?:event|e|ev|msg)\.origin/;

  for (const entry of jsEntries) {
    const src = entry.response?.body;
    if (!src) continue;
    const sourceFile = entry.url;

    for (const pattern of endpointPatterns) {
      pattern.lastIndex = 0;
      let m;
      while ((m = pattern.exec(src)) !== null) {
        const url = m[1];
        if (url.length > 3 && !url.match(/^\/(node_modules|webpack|__webpack|\.)/)) {
          endpoints.push({ url, source: sourceFile });
        }
      }
    }

    for (const { type, pattern } of secretPatterns) {
      pattern.lastIndex = 0;
      let m;
      while ((m = pattern.exec(src)) !== null) {
        secrets.push({ type, value: m[1] || m[0], source: sourceFile });
      }
    }

    for (const pattern of routePatterns) {
      pattern.lastIndex = 0;
      let m;
      while ((m = pattern.exec(src)) !== null) {
        const path = m[2] || m[1];
        if (path.startsWith('/') && path.length > 1) {
          routes.push({ path, source: sourceFile });
        }
      }
    }

    hostnamePattern.lastIndex = 0;
    let m;
    while ((m = hostnamePattern.exec(src)) !== null) {
      const h = m[1].split('/')[0].split(':')[0].split('?')[0];
      if (h.includes('.') && !h.includes(' ') && h.length < 100) {
        hostnames.add(h);
      }
    }

    const isLibrary = /jquery|react[-.]|vue\.|angular|lodash|underscore|moment|select2|magnific|bootstrap|core-js/i.test(sourceFile);
    for (const { type, pattern } of sinkPatterns) {
      pattern.lastIndex = 0;
      let sinkCount = 0;
      let firstCtx = '';
      let m;
      while ((m = pattern.exec(src)) !== null) {
        sinkCount++;
        if (!firstCtx) {
          const lineStart = src.lastIndexOf('\n', m.index) + 1;
          const lineEnd = src.indexOf('\n', m.index);
          firstCtx = src.substring(lineStart, lineEnd > -1 ? Math.min(lineEnd, lineStart + 200) : lineStart + 200).trim();
        }
      }
      if (sinkCount > 0) {
        sinks.push({ type, count: sinkCount, context: firstCtx, source: sourceFile, isLibrary });
      }
    }

    postMessagePattern.lastIndex = 0;
    while ((m = postMessagePattern.exec(src)) !== null) {
      const start = Math.max(0, m.index - 50);
      const end = Math.min(src.length, m.index + m[0].length + 500);
      const snippet = src.substring(start, end);
      const hasOriginCheck = originCheckPattern.test(snippet);
      postMessageHandlers.push({ hasOriginCheck, snippet: snippet.substring(0, 300), source: sourceFile });
    }
  }

  const uniqueEndpoints = [...new Map(endpoints.map(e => [e.url, e])).values()];
  const uniqueSecrets = [...new Map(secrets.map(s => [`${s.type}:${s.value}`, s])).values()];
  const uniqueRoutes = [...new Map(routes.map(r => [r.path, r])).values()];

  return {
    endpoints: uniqueEndpoints,
    secrets: uniqueSecrets,
    routes: uniqueRoutes,
    hostnames: [...hostnames],
    sinks,
    postMessageHandlers,
    jsFilesAnalyzed: jsEntries.length,
  };
}

const TOOLS = [
  {
    name: 'navigate',
    description: 'Navigate to a URL. Returns page title, final URL, and status.',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string', description: 'URL to navigate to' },
        waitUntil: { type: 'string', enum: ['load', 'domcontentloaded', 'networkidle', 'commit'], default: 'load' },
      },
      required: ['url'],
    },
  },
  {
    name: 'read_page',
    description: 'Read visible text content of the page or a specific element.',
    inputSchema: {
      type: 'object',
      properties: {
        selector: { type: 'string', description: 'CSS selector to read. Omit for full page.' },
        maxLength: { type: 'number', default: 50000 },
      },
    },
  },
  {
    name: 'read_html',
    description: 'Read raw HTML of the page or a specific element.',
    inputSchema: {
      type: 'object',
      properties: {
        selector: { type: 'string', description: 'CSS selector. Omit for full page.' },
        maxLength: { type: 'number', default: 100000 },
      },
    },
  },
  {
    name: 'execute_js',
    description: 'Execute JavaScript in the page context. Returns the serialized result.',
    inputSchema: {
      type: 'object',
      properties: {
        code: { type: 'string', description: 'JavaScript expression to evaluate.' },
      },
      required: ['code'],
    },
  },
  {
    name: 'click',
    description: 'Click an element on the page.',
    inputSchema: {
      type: 'object',
      properties: {
        selector: { type: 'string', description: 'CSS selector of element to click' },
        button: { type: 'string', enum: ['left', 'right', 'middle'], default: 'left' },
        clickCount: { type: 'number', default: 1 },
        force: { type: 'boolean', default: false, description: 'Force click even if element is not visible' },
      },
      required: ['selector'],
    },
  },
  {
    name: 'type_text',
    description: 'Type text into an input element.',
    inputSchema: {
      type: 'object',
      properties: {
        selector: { type: 'string', description: 'CSS selector of input element' },
        text: { type: 'string', description: 'Text to type' },
        clear: { type: 'boolean', default: true },
        delay: { type: 'number', default: 0 },
      },
      required: ['selector', 'text'],
    },
  },
  {
    name: 'fill_form',
    description: 'Fill multiple form fields at once.',
    inputSchema: {
      type: 'object',
      properties: {
        fields: {
          type: 'array',
          items: {
            type: 'object',
            properties: {
              selector: { type: 'string' },
              value: { type: 'string' },
              type: { type: 'string', enum: ['text', 'select', 'checkbox', 'radio', 'file'], default: 'text' },
            },
            required: ['selector', 'value'],
          },
        },
        submit: { type: 'string', description: 'CSS selector of submit button to click after filling' },
      },
      required: ['fields'],
    },
  },
  {
    name: 'screenshot',
    description: 'Take a screenshot. Saves to ~/hunting/evidence/ by default.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string' },
        fullPage: { type: 'boolean', default: false },
        selector: { type: 'string', description: 'CSS selector to capture specific element' },
      },
    },
  },
  {
    name: 'console_logs',
    description: 'Get captured browser console messages.',
    inputSchema: {
      type: 'object',
      properties: {
        level: { type: 'string', enum: ['log', 'warn', 'error', 'info', 'all'], default: 'all' },
        clear: { type: 'boolean', default: false },
        limit: { type: 'number', default: 100 },
      },
    },
  },
  {
    name: 'network_requests',
    description: 'Get captured network requests. Essential for API discovery, auth token extraction.',
    inputSchema: {
      type: 'object',
      properties: {
        urlPattern: { type: 'string', description: 'Regex to filter by URL' },
        method: { type: 'string' },
        statusCode: { type: 'number' },
        hasBody: { type: 'boolean' },
        limit: { type: 'number', default: 50 },
        includeBody: { type: 'boolean', default: false },
        since: { type: 'number', description: 'Only requests after this capture ID' },
      },
    },
  },
  {
    name: 'network_request_detail',
    description: 'Get full detail of a specific captured request including response body.',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'number', description: 'Request ID from network_requests listing' },
      },
      required: ['id'],
    },
  },
  {
    name: 'cookies',
    description: 'Get, set, or delete cookies.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['get', 'set', 'delete'], default: 'get' },
        domain: { type: 'string' },
        name: { type: 'string' },
        value: { type: 'string' },
      },
    },
  },
  {
    name: 'storage',
    description: 'Read/write localStorage or sessionStorage.',
    inputSchema: {
      type: 'object',
      properties: {
        type: { type: 'string', enum: ['local', 'session'], default: 'local' },
        action: { type: 'string', enum: ['getAll', 'get', 'set', 'delete', 'clear'], default: 'getAll' },
        key: { type: 'string' },
        value: { type: 'string' },
      },
    },
  },
  {
    name: 'list_tabs',
    description: 'List all open browser tabs.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'switch_tab',
    description: 'Switch to a different browser tab.',
    inputSchema: {
      type: 'object',
      properties: {
        index: { type: 'number', description: 'Tab index (0-based)' },
        url: { type: 'string', description: 'Switch to tab containing this URL substring' },
      },
    },
  },
  {
    name: 'new_tab',
    description: 'Open a new browser tab.',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string' },
      },
    },
  },
  {
    name: 'close_tab',
    description: 'Close a browser tab.',
    inputSchema: {
      type: 'object',
      properties: {
        index: { type: 'number' },
      },
    },
  },
  {
    name: 'scroll',
    description: 'Scroll the page or an element.',
    inputSchema: {
      type: 'object',
      properties: {
        direction: { type: 'string', enum: ['up', 'down', 'top', 'bottom'], default: 'down' },
        amount: { type: 'number', default: 500 },
        selector: { type: 'string' },
      },
    },
  },
  {
    name: 'press_key',
    description: 'Press a keyboard key or key combination.',
    inputSchema: {
      type: 'object',
      properties: {
        key: { type: 'string', description: 'Key name (e.g. "Enter", "Tab", "Escape")' },
        modifiers: { type: 'array', items: { type: 'string', enum: ['Control', 'Shift', 'Alt', 'Meta'] } },
      },
      required: ['key'],
    },
  },
  {
    name: 'wait_for',
    description: 'Wait for an element to appear on the page.',
    inputSchema: {
      type: 'object',
      properties: {
        selector: { type: 'string' },
        timeout: { type: 'number', default: 10000 },
        state: { type: 'string', enum: ['attached', 'visible', 'hidden', 'detached'], default: 'visible' },
      },
      required: ['selector'],
    },
  },
  {
    name: 'find_text',
    description: 'Search the page for text content. Returns matching elements with context.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string' },
        limit: { type: 'number', default: 20 },
      },
      required: ['query'],
    },
  },
  {
    name: 'mine_js',
    description: 'Extract endpoints, secrets, routes, hostnames, XSS sinks from ALL JS on the page.',
    inputSchema: {
      type: 'object',
      properties: {
        includeInline: { type: 'boolean', default: true },
      },
    },
  },
  {
    name: 'capture_auth',
    description: 'Extract all authentication data: cookies, tokens, auth headers, decoded JWTs.',
    inputSchema: {
      type: 'object',
      properties: {
        decode_jwt: { type: 'boolean', default: true },
      },
    },
  },
  {
    name: 'replay_request',
    description: 'Replay a captured network request with optional modifications. Essential for IDOR/BOLA testing.',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'number', description: 'Request ID from network_requests to replay' },
        modifications: {
          type: 'object',
          properties: {
            url: { type: 'string' },
            method: { type: 'string' },
            headers: { type: 'object', description: 'Override/add headers. For A->B IDOR, swap Authorization or Cookie to account B here.' },
            body: { type: 'string' },
          },
        },
        stripAuth: { type: 'boolean', default: false, description: 'Drop Authorization/Cookie to test whether the endpoint needs auth at all (negative control).' },
      },
      required: ['id'],
    },
  },
  {
    name: 'api_summary',
    description: 'Deduplicated summary of every API/XHR call seen (method + path + status + auth). The fastest way to map the live attack surface after browsing.',
    inputSchema: {
      type: 'object',
      properties: {
        urlPattern: { type: 'string', description: 'Regex to filter URLs (optional)' },
        idBearingOnly: { type: 'boolean', default: false, description: 'Only show endpoints whose URL or body carries an id/uuid/email (BOLA candidates).' },
      },
    },
  },
  {
    name: 'find_forms',
    description: 'Enumerate all forms with fields, actions, methods, CSRF tokens.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'network_clear',
    description: 'Clear the network capture buffer.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'intercept',
    description: 'Set up request interception rules. Modify requests/responses on the fly for testing.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['add', 'list', 'clear'], default: 'add' },
        urlPattern: { type: 'string', description: 'URL pattern to match (regex)' },
        modify: {
          type: 'object',
          properties: {
            status: { type: 'number' },
            headers: { type: 'object' },
            body: { type: 'string' },
            block: { type: 'boolean' },
          },
        },
      },
    },
  },
  {
    name: 'wait_for_navigation',
    description: 'Wait for a navigation to complete (useful after clicking a link).',
    inputSchema: {
      type: 'object',
      properties: {
        timeout: { type: 'number', default: 30000 },
        urlPattern: { type: 'string', description: 'Wait for URL matching this pattern' },
      },
    },
  },
  {
    name: 'evaluate_handle',
    description: 'Execute JS and return a handle for chaining. Useful for complex DOM operations.',
    inputSchema: {
      type: 'object',
      properties: {
        code: { type: 'string' },
      },
      required: ['code'],
    },
  },
];

const interceptRules = [];

async function handleTool(name, args) {
  switch (name) {
    case 'navigate': {
      const page = await ensurePage();
      const resp = await page.goto(args.url, {
        waitUntil: args.waitUntil || 'load',
        timeout: 60000,
      });
      return {
        url: page.url(),
        title: await page.title(),
        status: resp?.status() ?? null,
        headers: resp?.headers() ?? {},
      };
    }

    case 'read_page': {
      const page = await ensurePage();
      const maxLen = args.maxLength || 50000;
      let text;
      if (args.selector) {
        const el = page.locator(args.selector).first();
        text = await el.innerText({ timeout: 5000 }).catch(() => null);
        if (text === null) return { error: `Element not found: ${args.selector}` };
      } else {
        text = await page.innerText('body').catch(() => '');
      }
      return { text: text.substring(0, maxLen), length: text.length, truncated: text.length > maxLen, url: page.url() };
    }

    case 'read_html': {
      const page = await ensurePage();
      const maxLen = args.maxLength || 100000;
      let html;
      if (args.selector) {
        html = await page.locator(args.selector).first().innerHTML({ timeout: 5000 }).catch(() => null);
        if (html === null) return { error: `Element not found: ${args.selector}` };
      } else {
        html = await page.content();
      }
      return { html: html.substring(0, maxLen), length: html.length, truncated: html.length > maxLen };
    }

    case 'execute_js': {
      const page = await ensurePage();
      try {
        const result = await page.evaluate(args.code);
        return { result: JSON.parse(JSON.stringify(result ?? null)) };
      } catch (e) {
        return { error: e.message };
      }
    }

    case 'click': {
      const page = await ensurePage();
      await page.click(args.selector, {
        button: args.button || 'left',
        clickCount: args.clickCount || 1,
        force: args.force || false,
        timeout: 10000,
      });
      return { clicked: args.selector, url: page.url() };
    }

    case 'type_text': {
      const page = await ensurePage();
      if (args.clear !== false) {
        await page.fill(args.selector, '', { timeout: 5000 });
      }
      if (args.delay) {
        await page.type(args.selector, args.text, { delay: args.delay });
      } else {
        await page.fill(args.selector, args.text, { timeout: 5000 });
      }
      return { typed: args.text.length + ' chars', selector: args.selector };
    }

    case 'fill_form': {
      const page = await ensurePage();
      const results = [];
      for (const field of args.fields) {
        try {
          if (field.type === 'select') {
            await page.selectOption(field.selector, field.value, { timeout: 5000 });
          } else if (field.type === 'checkbox' || field.type === 'radio') {
            const checked = await page.isChecked(field.selector);
            if ((field.value === 'true') !== checked) await page.click(field.selector);
          } else if (field.type === 'file') {
            await page.setInputFiles(field.selector, field.value);
          } else {
            await page.fill(field.selector, field.value, { timeout: 5000 });
          }
          results.push({ selector: field.selector, status: 'ok' });
        } catch (e) {
          results.push({ selector: field.selector, status: 'error', error: e.message });
        }
      }
      if (args.submit) {
        await page.click(args.submit, { timeout: 5000 });
        results.push({ selector: args.submit, status: 'submitted' });
      }
      return { results };
    }

    case 'screenshot': {
      const page = await ensurePage();
      mkdirSync(EVIDENCE_DIR, { recursive: true });
      const filename = args.path || join(EVIDENCE_DIR, `screenshot-${Date.now()}.png`);
      if (args.selector) {
        await page.locator(args.selector).screenshot({ path: filename, timeout: 5000 });
      } else {
        await page.screenshot({ path: filename, fullPage: args.fullPage || false });
      }
      return { saved: filename, url: page.url() };
    }

    case 'console_logs': {
      const level = args.level || 'all';
      const limit = args.limit || 100;
      let msgs = level === 'all' ? [...consoleMessages] : consoleMessages.filter(m => m.level === level);
      msgs = msgs.slice(-limit);
      if (args.clear) consoleMessages.length = 0;
      return { messages: msgs, total: consoleMessages.length };
    }

    case 'network_requests': {
      let filtered = [...networkCapture];
      if (args.since !== undefined) filtered = filtered.filter(r => r.id > args.since);
      if (args.urlPattern) {
        const re = new RegExp(args.urlPattern, 'i');
        filtered = filtered.filter(r => re.test(r.url));
      }
      if (args.method) filtered = filtered.filter(r => r.method === args.method.toUpperCase());
      if (args.statusCode) filtered = filtered.filter(r => r.response?.status === args.statusCode);
      if (args.hasBody) filtered = filtered.filter(r => r.response?.body);
      filtered = filtered.slice(-(args.limit || 50));

      return {
        requests: filtered.map(r => ({
          id: r.id,
          method: r.method,
          url: r.url,
          status: r.response?.status,
          mimeType: r.response?.mimeType,
          postData: r.postData ? r.postData.substring(0, 2000) : null,
          responseBody: args.includeBody && r.response?.body ? r.response.body.substring(0, 5000) : undefined,
          hasBody: !!r.response?.body,
          bodySize: r.response?.body?.length || 0,
        })),
        total: networkCapture.length,
      };
    }

    case 'network_request_detail': {
      const entry = networkCapture.find(r => r.id === args.id);
      if (!entry) return { error: `Request ${args.id} not found` };
      return {
        id: entry.id,
        method: entry.method,
        url: entry.url,
        requestHeaders: entry.headers,
        postData: entry.postData,
        response: entry.response ? {
          status: entry.response.status,
          statusText: entry.response.statusText,
          headers: entry.response.headers,
          mimeType: entry.response.mimeType,
          body: entry.response.body,
          bodySize: entry.response.body?.length || 0,
        } : null,
      };
    }

    case 'cookies': {
      const page = await ensurePage();
      if (args.action === 'set') {
        const url = page.url();
        const domain = args.domain || new URL(url).hostname;
        await context.addCookies([{ name: args.name, value: args.value, domain, path: '/' }]);
        return { set: args.name };
      }
      if (args.action === 'delete') {
        const cookies = await context.cookies();
        const target = cookies.find(c => c.name === args.name);
        if (target) await context.clearCookies({ name: args.name });
        return { deleted: args.name };
      }
      let cookies = await context.cookies();
      if (args.domain) cookies = cookies.filter(c => c.domain.includes(args.domain));
      return { cookies };
    }

    case 'storage': {
      const page = await ensurePage();
      const st = args.type === 'session' ? 'sessionStorage' : 'localStorage';
      if (args.action === 'set') {
        await page.evaluate(({ st, key, value }) => window[st].setItem(key, value), { st, key: args.key, value: args.value });
        return { set: args.key };
      }
      if (args.action === 'get') {
        const val = await page.evaluate(({ st, key }) => window[st].getItem(key), { st, key: args.key });
        return { key: args.key, value: val };
      }
      if (args.action === 'delete') {
        await page.evaluate(({ st, key }) => window[st].removeItem(key), { st, key: args.key });
        return { deleted: args.key };
      }
      if (args.action === 'clear') {
        await page.evaluate(st => window[st].clear(), st);
        return { cleared: st };
      }
      const data = await page.evaluate(st => {
        const obj = {};
        for (let i = 0; i < window[st].length; i++) {
          const key = window[st].key(i);
          obj[key] = window[st].getItem(key);
        }
        return obj;
      }, st);
      return { storage: st, data, count: Object.keys(data).length };
    }

    case 'list_tabs': {
      await ensureBrowser();
      const pages = context.pages();
      const tabs = [];
      for (let i = 0; i < pages.length; i++) {
        tabs.push({
          index: i,
          url: pages[i].url(),
          title: await pages[i].title().catch(() => ''),
          active: pages[i] === activePage,
        });
      }
      return { tabs };
    }

    case 'switch_tab': {
      await ensureBrowser();
      const pages = context.pages();
      let target;
      if (args.url) {
        target = pages.find(p => p.url().includes(args.url));
        if (!target) return { error: `No tab with URL containing: ${args.url}` };
      } else if (args.index !== undefined) {
        target = pages[args.index];
        if (!target) return { error: `Tab index ${args.index} out of range (${pages.length} tabs)` };
      }
      activePage = target;
      setupCapture(activePage);
      await activePage.bringToFront();
      return { switched: activePage.url(), title: await activePage.title() };
    }

    case 'new_tab': {
      await ensureBrowser();
      const page = await context.newPage();
      setupCapture(page);
      activePage = page;
      if (args.url) {
        await page.goto(args.url, { waitUntil: 'load', timeout: 60000 });
      }
      return { url: page.url(), title: await page.title() };
    }

    case 'close_tab': {
      await ensureBrowser();
      const pages = context.pages();
      const idx = args.index ?? pages.indexOf(activePage);
      if (idx < 0 || idx >= pages.length) return { error: 'Invalid tab index' };
      await pages[idx].close();
      const remaining = context.pages();
      activePage = remaining[0] || null;
      if (activePage) setupCapture(activePage);
      return { closed: idx, remaining: remaining.length };
    }

    case 'scroll': {
      const page = await ensurePage();
      const sel = args.selector || null;
      if (args.direction === 'top') {
        await page.evaluate(s => { (s ? document.querySelector(s) : window).scrollTo(0, 0); }, sel);
      } else if (args.direction === 'bottom') {
        await page.evaluate(s => {
          const el = s ? document.querySelector(s) : document.documentElement;
          (s ? el : window).scrollTo(0, el.scrollHeight);
        }, sel);
      } else {
        const delta = args.direction === 'up' ? -(args.amount || 500) : (args.amount || 500);
        await page.evaluate(({ delta, s }) => { (s ? document.querySelector(s) : window).scrollBy(0, delta); }, { delta, s: sel });
      }
      return { scrolled: args.direction, amount: args.amount || 500 };
    }

    case 'press_key': {
      const page = await ensurePage();
      const combo = [];
      if (args.modifiers?.length) combo.push(...args.modifiers);
      combo.push(args.key);
      await page.keyboard.press(combo.join('+'));
      return { pressed: args.key, modifiers: args.modifiers };
    }

    case 'wait_for': {
      const page = await ensurePage();
      try {
        await page.locator(args.selector).waitFor({
          state: args.state || 'visible',
          timeout: args.timeout || 10000,
        });
        const text = await page.locator(args.selector).first().textContent({ timeout: 2000 }).catch(() => '');
        return { found: true, text: text?.substring(0, 500) };
      } catch {
        return { found: false, error: `Timeout waiting for ${args.selector}` };
      }
    }

    case 'find_text': {
      const page = await ensurePage();
      const results = await page.evaluate(({ query, limit }) => {
        const matches = [];
        const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, null);
        const q = query.toLowerCase();
        while (walker.nextNode() && matches.length < limit) {
          const text = walker.currentNode.textContent;
          if (text.toLowerCase().includes(q)) {
            const el = walker.currentNode.parentElement;
            matches.push({
              text: text.trim().substring(0, 200),
              tag: el?.tagName,
              id: el?.id || null,
              className: el?.className?.toString()?.substring(0, 100) || null,
              selector: el?.id ? `#${el.id}` : el?.tagName?.toLowerCase(),
            });
          }
        }
        return matches;
      }, { query: args.query, limit: args.limit || 20 });
      return { matches: results, count: results.length };
    }

    case 'mine_js': {
      const page = await ensurePage();
      const jsEntries = networkCapture.filter(r =>
        r.response?.body && (r.response.mimeType?.includes('javascript') || r.url.match(/\.js(\?|$)/))
      );
      if (args.includeInline !== false) {
        const inlineScripts = await page.evaluate(() =>
          Array.from(document.querySelectorAll('script:not([src])')).map(s => s.textContent).filter(t => t.length > 50)
        );
        for (const script of inlineScripts) {
          jsEntries.push({ url: page.url() + '#inline', response: { body: script, mimeType: 'application/javascript' } });
        }
      }
      return mineJavaScript(jsEntries);
    }

    case 'capture_auth': {
      const page = await ensurePage();
      const cookies = await context.cookies();
      const authCookies = cookies.filter(c => /session|token|auth|jwt|sid|csrf|xsrf/i.test(c.name));

      const storageAuth = await page.evaluate(() => {
        const auth = {};
        for (const st of ['localStorage', 'sessionStorage']) {
          for (let i = 0; i < window[st].length; i++) {
            const key = window[st].key(i);
            if (/token|auth|jwt|session|user|cred|api.?key/i.test(key)) auth[`${st}:${key}`] = window[st].getItem(key);
          }
        }
        return auth;
      });

      const authHeaders = [];
      for (const req of networkCapture.slice(-100)) {
        const authHeader = Object.entries(req.headers).find(([k]) =>
          /authorization|x-api-key|x-auth|x-token|x-csrf/i.test(k)
        );
        if (authHeader) authHeaders.push({ url: req.url, header: authHeader[0], value: authHeader[1] });
      }
      const uniqueAuth = [...new Map(authHeaders.map(a => [`${a.header}:${a.value}`, a])).values()];

      const jwts = [];
      if (args.decode_jwt !== false) {
        const allTokens = [
          ...authCookies.map(c => c.value),
          ...Object.values(storageAuth),
          ...uniqueAuth.map(a => a.value.replace(/^Bearer\s+/i, '')),
        ];
        for (const token of allTokens) {
          if (token.match(/^eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\./)) {
            try {
              const parts = token.split('.');
              const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString());
              const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString());
              jwts.push({ header, payload, raw: token.substring(0, 50) + '...' });
            } catch {}
          }
        }
      }

      return { cookies: authCookies, storage: storageAuth, headers: uniqueAuth, jwts };
    }

    case 'replay_request': {
      const entry = networkCapture.find(r => r.id === args.id);
      if (!entry) return { error: `Request ${args.id} not found` };
      await ensureBrowser();

      const mods = args.modifications || {};
      const url = mods.url || entry.url;
      const method = (mods.method || entry.method).toUpperCase();
      const headers = { ...entry.headers, ...(mods.headers || {}) };
      const body = mods.body ?? entry.postData;
      // Strip hop-by-hop / auto-managed headers so the replay is well-formed.
      for (const h of Object.keys(headers)) {
        if (/^(host|content-length|connection|:.*)$/i.test(h)) delete headers[h];
      }

      // Two auth modes for IDOR/BOLA:
      //   default: send through the browser's cookie jar (account A's live session).
      //   stripAuth=true: drop Authorization + Cookie to prove an endpoint needs no auth at all.
      if (args.stripAuth) {
        for (const h of Object.keys(headers)) if (/^(authorization|cookie|x-api-key|x-auth|x-token)$/i.test(h)) delete headers[h];
      }

      try {
        // Playwright's request context shares the active context's cookie jar + proxy.
        const apiCtx = context.request;
        const opts = { method, headers, maxRedirects: 0, timeout: 30000, failOnStatusCode: false };
        if (body && method !== 'GET' && method !== 'HEAD') opts.data = body;
        const resp = await apiCtx.fetch(url, opts);
        const respHeaders = resp.headers();
        const ct = respHeaders['content-type'] || '';
        let respBody;
        if (/json|text|html|xml|javascript/.test(ct)) {
          respBody = await resp.text();
          if (respBody.length > MAX_RESPONSE_BODY) respBody = respBody.substring(0, MAX_RESPONSE_BODY) + '\n... (truncated)';
        } else {
          respBody = `[binary: ${ct}, ${respHeaders['content-length'] || '?'} bytes]`;
        }
        return {
          status: resp.status(),
          statusText: resp.statusText(),
          headers: respHeaders,
          body: respBody,
          sentThroughSession: !args.stripAuth,
          sentHeaders: headers,
          original: { method: entry.method, url: entry.url, status: entry.response?.status },
        };
      } catch (e) {
        return { error: e.message };
      }
    }

    case 'find_forms': {
      const page = await ensurePage();
      const forms = await page.evaluate(() => {
        return Array.from(document.querySelectorAll('form')).map(form => {
          const fields = Array.from(form.querySelectorAll('input, select, textarea')).map(el => ({
            tag: el.tagName.toLowerCase(),
            type: el.type || null,
            name: el.name || null,
            id: el.id || null,
            value: el.type === 'password' ? '***' : (el.value?.substring(0, 100) || null),
            required: el.required,
            placeholder: el.placeholder || null,
          }));
          const csrfField = fields.find(f => /csrf|xsrf|token|_token/i.test(f.name || ''));
          return {
            action: form.action,
            method: form.method,
            id: form.id || null,
            fields,
            csrfToken: csrfField ? { name: csrfField.name, value: csrfField.value } : null,
            submitButton: form.querySelector('[type="submit"]')?.textContent?.trim() || null,
          };
        });
      });
      return { forms, count: forms.length };
    }

    case 'api_summary': {
      const re = args.urlPattern ? new RegExp(args.urlPattern, 'i') : null;
      const idRe = /(?:\/|=|:)(?:\d{2,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})|[?&](?:id|user|customer|account|uuid|order|email)=/i;
      const seen = new Map();
      for (const r of networkCapture) {
        // API/XHR-ish only: JSON/GraphQL/REST, or fetch/xhr resource type.
        const isApi = /xhr|fetch/.test(r.resourceType || '') ||
          /json|graphql/.test(r.response?.mimeType || '') ||
          /\/(api|rest|graphql|v[0-9]+)\//.test(r.url);
        if (!isApi) continue;
        if (re && !re.test(r.url)) continue;
        let u; try { u = new URL(r.url); } catch { continue; }
        const path = u.pathname;
        const idBearing = idRe.test(r.url) || idRe.test(r.postData || '');
        if (args.idBearingOnly && !idBearing) continue;
        const key = `${r.method} ${u.host}${path}`;
        const hasAuth = Object.keys(r.headers || {}).some(h => /authorization|x-api-key|x-auth|cookie/i.test(h));
        const cur = seen.get(key);
        if (cur) { cur.count++; cur.statuses.add(r.response?.status); }
        else seen.set(key, {
          method: r.method, host: u.host, path,
          statuses: new Set([r.response?.status]),
          hasAuth, idBearing, exampleId: r.id, count: 1,
        });
      }
      const endpoints = [...seen.values()].map(e => ({
        endpoint: `${e.method} ${e.host}${e.path}`,
        statuses: [...e.statuses].filter(s => s != null),
        hasAuth: e.hasAuth,
        idBearing: e.idBearing,
        hits: e.count,
        exampleRequestId: e.exampleId,
      }));
      endpoints.sort((a, b) => (b.idBearing - a.idBearing) || (b.hits - a.hits));
      return { endpoints, total: endpoints.length, bolaCandidates: endpoints.filter(e => e.idBearing).length };
    }

    case 'network_clear': {
      networkCapture.length = 0;
      return { cleared: true };
    }

    case 'intercept': {
      if (args.action === 'list') return { rules: interceptRules.map((r, i) => ({ id: i, pattern: r.pattern, modify: r.modify })) };
      if (args.action === 'clear') {
        interceptRules.length = 0;
        return { cleared: true };
      }
      if (!args.urlPattern) return { error: 'urlPattern required' };
      const rule = { pattern: args.urlPattern, re: new RegExp(args.urlPattern, 'i'), modify: args.modify || {} };
      interceptRules.push(rule);

      const page = await ensurePage();
      if (!page._interceptSetup) {
        page._interceptSetup = true;
        await page.route('**/*', async (route) => {
          const url = route.request().url();
          const matchedRule = interceptRules.find(r => r.re.test(url));
          if (!matchedRule) { await route.continue(); return; }
          if (matchedRule.modify.block) { await route.abort('blockedbyclient'); return; }
          if (matchedRule.modify.status || matchedRule.modify.body || matchedRule.modify.headers) {
            await route.fulfill({
              status: matchedRule.modify.status || 200,
              headers: matchedRule.modify.headers || {},
              body: matchedRule.modify.body || '',
            });
            return;
          }
          await route.continue();
        });
      }
      return { added: args.urlPattern, totalRules: interceptRules.length };
    }

    case 'wait_for_navigation': {
      const page = await ensurePage();
      try {
        if (args.urlPattern) {
          await page.waitForURL(new RegExp(args.urlPattern), { timeout: args.timeout || 30000 });
        } else {
          await page.waitForLoadState('load', { timeout: args.timeout || 30000 });
        }
        return { url: page.url(), title: await page.title() };
      } catch (e) {
        return { error: e.message, currentUrl: page.url() };
      }
    }

    case 'evaluate_handle': {
      const page = await ensurePage();
      try {
        const result = await page.evaluate(args.code);
        return { result: JSON.parse(JSON.stringify(result ?? null)) };
      } catch (e) {
        return { error: e.message };
      }
    }

    default:
      return { error: `Unknown tool: ${name}` };
  }
}

const server = new Server(
  { name: 'hunter-browser', version: '2.0.0' },
  { capabilities: { tools: {} } }
);

server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: TOOLS }));

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;
  try {
    const result = await handleTool(name, args || {});
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  } catch (e) {
    return {
      content: [{ type: 'text', text: JSON.stringify({ error: e.message, stack: e.stack?.split('\n').slice(0, 3).join('\n') }) }],
      isError: true,
    };
  }
});

const transport = new StdioServerTransport();
await server.connect(transport);
process.stderr.write(`[hunter-browser] MCP v2.1 (Playwright) started. ${TOOLS.length} tools. mode=${CDP_URL ? 'cdp' : (HEADED ? 'headed' : 'headless')}${PERSIST && !CDP_URL ? '+persistent' : ''}\n`);
