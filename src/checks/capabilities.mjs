// What an MCP server or tool gives an agent, in the three legs of Meta's Agents Rule of Two:
//   untrusted  - reads content that an outsider can write (web pages, issues, mail, chat, tickets)
//   private    - reaches private data or secrets (mail boxes, drives, databases, private repositories, files)
//   act        - changes state or communicates externally (writes, sends, posts, browses to URLs, runs commands)
//
// Servers are recognised by words in their name and launch command. This is a heuristic: a server not in the table
// is reported as unclassified, and a project can state the legs of any server in .agent-security-kit.json
// ("mcpCapabilities": { "<server name>": ["untrusted", "private", "act"] }).

export const LEGS = ["untrusted", "private", "act"];

// Words are matched between non-letters, so "exa" does not match "example".
const w = (...alts) => new RegExp(`(^|[^a-z])(${alts.join("|")})([^a-z]|$)`);
// [pattern, legs, note]
const TABLE = [
  [w("github", "gitlab", "bitbucket", "gitea"), ["untrusted", "private", "act"], "issues and pull requests are written by outsiders; private repositories; can write"],
  [w("slack", "discord", "teams", "mattermost", "telegram", "whatsapp", "zulip"), ["untrusted", "private", "act"], "messages from others; private channels; can post"],
  [w("gmail", "e-?mail", "mail", "imap", "smtp", "outlook", "mailgun", "postmark", "sendgrid", "resend"), ["untrusted", "private", "act"], "incoming mail is written by outsiders; private mail; can send"],
  [w("jira", "linear", "atlassian", "confluence", "asana", "trello", "clickup", "zendesk", "intercom", "freshdesk", "helpscout"), ["untrusted", "private", "act"], "tickets written by others; internal data; can write"],
  [w("notion", "obsidian", "airtable", "coda"), ["untrusted", "private", "act"], "shared pages; private notes; can write"],
  [w("puppeteer", "playwright", "browser", "chrome", "chrome-devtools", "selenium", "browserbase", "stagehand"), ["untrusted", "private", "act"], "reads any web page; signed-in sessions; can navigate and submit forms"],
  [w("fetch", "firecrawl", "scrape", "scraper", "crawl", "crawler", "jina", "web-?reader"), ["untrusted", "act"], "reads any web page; a request URL can carry data out"],
  [w("brave", "brave-search", "tavily", "exa", "perplexity", "serp", "serpapi", "search", "duckduckgo", "kagi", "bing"), ["untrusted"], "search results are written by outsiders"],
  [w("reddit", "twitter", "hackernews", "youtube", "rss", "feeds?"), ["untrusted"], "public posts written by outsiders"],
  [w("google-?drive", "gdrive", "drive", "dropbox", "onedrive", "sharepoint"), ["untrusted", "private", "act"], "shared documents; private files; can write"],
  [w("calendar", "gcal"), ["untrusted", "private", "act"], "invitations from others; private schedule; can create events"],
  [w("postgres", "postgresql", "mysql", "sqlite", "mongo", "mongodb", "redis", "supabase", "database", "db", "bigquery", "snowflake", "clickhouse", "neon", "planetscale", "dynamodb"), ["private", "act"], "private data; can write"],
  [w("filesystem", "fs", "files"), ["private", "act"], "reads and writes local files"],
  [w("shell", "terminal", "desktop-?commander", "exec", "command", "ssh", "kubectl", "kubernetes", "k8s", "docker"), ["private", "act"], "runs commands"],
  [w("aws", "gcp", "google-?cloud", "azure", "cloudflare", "vercel", "netlify", "heroku", "digitalocean"), ["private", "act"], "cloud account access; can change infrastructure"],
  [w("stripe", "paddle", "paypal", "shopify", "square", "hubspot", "salesforce", "quickbooks", "xero"), ["private", "act"], "business data; can change records or money"],
  [w("sentry", "datadog", "grafana", "pagerduty"), ["untrusted", "private"], "error texts can contain attacker input; internal data"],
  [w("1password", "bitwarden", "vault", "keychain", "secrets?"), ["private"], "secrets"],
  [w("memory", "knowledge-?graph"), ["private"], "stored context (can be poisoned by earlier sessions)"],
  [w("git"), ["private", "act"], "local repository; can write to it"],
];

/**
 * Legs for a server: `{ legs: [...], note, known }`. `overrides` (from the project config) win.
 * `text` is the server's launch command and URL.
 */
export function serverLegs(name, text, overrides = {}) {
  if (overrides && Object.prototype.hasOwnProperty.call(overrides, name)) {
    const legs = (overrides[name] || []).filter((l) => LEGS.includes(l));
    return { legs, note: "from .agent-security-kit.json", known: true };
  }
  const t = `${name} ${text}`.toLowerCase();
  for (const [re, legs, note] of TABLE) if (re.test(t)) return { legs, note, known: true };
  return { legs: [], note: "unclassified: state its legs in .agent-security-kit.json", known: false };
}

const INTERPRETERS = new Set([
  "sh", "bash", "zsh", "dash", "fish", "ksh", "python", "python3", "node", "deno", "bun", "perl", "ruby", "php", "lua",
  "pwsh", "powershell", "eval", "exec", "source", "sudo", "su", "env", "xargs", "npx", "bunx", "uvx", "pipx", "docker",
  "podman", "kubectl", "ssh", "osascript", "awk", "nohup", "timeout", "nice", "time", "watch",
]);
const SUBCOMMAND_TOOLS = new Set(["npm", "pnpm", "yarn", "uv", "pip", "pip3", "make", "find", "git", "cargo", "go"]);
const DOWNLOADERS = new Set(["curl", "wget", "http", "https", "xh", "nc", "ncat", "netcat", "socat", "scp", "rsync", "ftp", "sftp", "telnet"]);
// Commands that resolve any host name they are given: with free arguments they send data out through DNS
// (CVE-2025-55284). Only rules with a wildcard count; an exact command cannot vary the name.
const DNS_TOOLS = new Set(["ping", "ping6", "dig", "nslookup", "host", "drill"]);

/**
 * Judge a Claude Code permission rule ("Bash(npm run test:*)", "WebFetch", "mcp__github__get_issue", ...).
 * Returns { tool, spec, shell: "unrestricted"|"interpreter"|"downloader"|"dns"|null, cmd, network, untrusted, mcp }.
 */
export function judgeRule(ruleText) {
  const m = /^\s*([A-Za-z_][\w*-]*)(?:\((.*)\))?\s*$/s.exec(String(ruleText));
  if (!m) return { tool: String(ruleText), spec: null, shell: null, cmd: null, network: false, untrusted: false, mcp: null };
  const tool = m[1];
  const spec = m[2] === undefined ? null : m[2].trim();
  const out = { tool, spec, shell: null, cmd: null, network: false, untrusted: false, mcp: null };
  if (tool === "Bash") {
    if (spec === null || spec === "" || /^(\*|:\*|\*\*)$/.test(spec)) out.shell = "unrestricted";
    else {
      const words = spec.replace(/(:\*|\s\*|\*)$/, "").trim().split(/\s+/);
      const first = words[0].replace(/^.*\//, "");
      out.cmd = first;
      // Package managers and build tools are only "any command" when any subcommand, exec or dlx is allowed.
      if (SUBCOMMAND_TOOLS.has(first)) {
        if (words.length === 1 || /^(exec|x|dlx|run-script|tool)$/.test(words[1] || "")) out.shell = "interpreter";
      } else if (INTERPRETERS.has(first)) out.shell = "interpreter";
      else if (DOWNLOADERS.has(first)) { out.shell = "downloader"; out.network = true; }
      else if (DNS_TOOLS.has(first) && /\*$/.test(spec)) { out.shell = "dns"; out.network = true; }
    }
  } else if (tool === "WebFetch") {
    out.untrusted = true;
    if (spec === null || spec === "" || /^domain:\*$/.test(spec)) out.network = true;
  } else if (tool === "WebSearch") {
    out.untrusted = true;
  } else if (tool.startsWith("mcp__")) {
    const parts = tool.split("__");
    if (parts[1] === "" || parts[1] === "*" || parts[1] === undefined) out.mcp = { server: "*", tool: "*" };
    else out.mcp = { server: parts[1], tool: parts[2] && parts[2] !== "*" ? parts.slice(2).join("__") : "*" };
  }
  return out;
}

/** Split a skill's allowed-tools / an agent's tools value into rule strings. */
export function splitToolList(value) {
  const items = Array.isArray(value) ? value : [value];
  const out = [];
  for (const it of items) {
    const s = String(it ?? "");
    let depth = 0;
    let cur = "";
    for (const c of s) {
      if (c === "(") depth++;
      if (c === ")") depth = Math.max(0, depth - 1);
      if (depth === 0 && (c === "," || /\s/.test(c))) {
        if (cur.trim()) out.push(cur.trim());
        cur = "";
        continue;
      }
      cur += c;
    }
    if (cur.trim()) out.push(cur.trim());
  }
  return out;
}
