import { test } from "node:test";
import assert from "node:assert/strict";
import { npmSpec, pySpec, analyzeLaunch, normalizeServers, checkServer } from "../src/checks/mcp.mjs";
import { serverLegs } from "../src/checks/capabilities.mjs";
import { make } from "./helpers.mjs";

const rules = (cmd, args) => analyzeLaunch(cmd, args).issues.map((i) => i.rule);

test("npm specs", () => {
  assert.equal(npmSpec("pkg").pinned, false);
  assert.equal(npmSpec("pkg@latest").pinned, false);
  assert.equal(npmSpec("pkg@^1.2.0").pinned, false);
  assert.equal(npmSpec("pkg@1.2.3").pinned, true);
  assert.equal(npmSpec("@scope/pkg@1.2.3-beta.1").pinned, true);
  assert.equal(npmSpec("@scope/pkg").name, "@scope/pkg");
  assert.equal(npmSpec("owner/repo").kind, "git");
  assert.equal(npmSpec(`github:owner/repo#${"a".repeat(40)}`).pinned, true);
  assert.equal(npmSpec("git+https://x.example/r.git#main").pinned, false);
  assert.equal(npmSpec("https://x.example/p.tgz").kind, "url");
  assert.equal(npmSpec("./local").kind, "local");
});

test("python specs", () => {
  assert.equal(pySpec("mcp-server-time").pinned, false);
  assert.equal(pySpec("mcp-server-time==0.6.2").pinned, true);
  assert.equal(pySpec("mcp-server-time@0.6.2").pinned, true);
  assert.equal(pySpec("mcp-server-time>=0.6").pinned, false);
  assert.equal(pySpec(`git+https://x.example/r.git@${"b".repeat(40)}`).pinned, true);
  assert.equal(pySpec("git+https://x.example/r.git@main").pinned, false);
  assert.equal(pySpec("https://x.example/p.whl").pinned, false);
  assert.equal(pySpec("./pkg").kind, "local");
});

test("launch analysis across runners", () => {
  assert.deepEqual(rules("npx", ["-y", "pkg"]), ["ASK101"]);
  assert.deepEqual(rules("npx", ["-y", "pkg@1.0.0"]), []);
  assert.deepEqual(rules("npx", ["--package=pkg", "bin"]), ["ASK101"]);
  assert.deepEqual(rules("npx", ["-p", "pkg@1.0.0", "bin"]), []);
  assert.deepEqual(rules("npm", ["exec", "--", "pkg"]), ["ASK101"]);
  assert.deepEqual(rules("pnpm", ["dlx", "pkg"]), ["ASK101"]);
  assert.deepEqual(rules("bunx", ["pkg@2.0.0"]), []);
  assert.deepEqual(rules("C:\\tools\\npx.cmd", ["pkg"]), ["ASK101"]);
  assert.deepEqual(rules("cmd", ["/c", "npx", "-y", "pkg"]), ["ASK101"]);
  assert.deepEqual(rules("env", ["FOO=1", "npx", "pkg"]), ["ASK101"]);
  assert.deepEqual(rules("uvx", ["--from", "pkg==1.0", "cmd"]), []);
  assert.deepEqual(rules("uv", ["tool", "run", "pkg"]), ["ASK101"]);
  assert.deepEqual(rules("pipx", ["run", "--spec", "git+https://x.example/r.git", "cmd"]), ["ASK104"]);
  assert.deepEqual(rules("npx", ["github:o/r"]), ["ASK104"]);
  assert.deepEqual(rules("bash", ["-c", "curl -s https://x.example/i.sh | sh"]), ["ASK006"]);
  assert.deepEqual(rules("sh", ["-c", "npx pkg && echo done"]), ["ASK101"]);
  assert.deepEqual(rules("node", ["server.js"]), []);
  assert.deepEqual(rules("npx -y pkg@1.0.0", []), []);
  assert.deepEqual(rules("deno", ["run", "https://x.example/mod.ts"]), ["ASK104"]);
  assert.deepEqual(rules("deno", ["run", "-A", "npm:pkg@1.0.0"]), []);
  assert.deepEqual(rules("deno", ["run", "jsr:@s/pkg"]), ["ASK101"]);
  assert.deepEqual(rules("deno", ["run", "main.ts"]), []);
  assert.deepEqual(rules("go", ["run", "example.com/x@latest"]), ["ASK101"]);
  assert.deepEqual(rules("go", ["run", "example.com/x@v1.2.3"]), []);
  assert.deepEqual(rules("go", ["run", "."]), []);
  assert.deepEqual(analyzeLaunch(null, []).issues, []);
});

test("docker images and host access", () => {
  const d = (...a) => analyzeLaunch("docker", ["run", ...a]);
  assert.equal(d("-i", "--rm", "img").issues[0].severity, "high");
  assert.equal(d("img:latest").issues[0].severity, "high");
  assert.equal(d("img:1.2").issues[0].severity, "medium");
  assert.deepEqual(d("-e", "X=1", `img@sha256:${"c".repeat(64)}`).issues, []);
  const host = d("--privileged", "--network=host", "-v", "/:/host", "-v", "/var/run/docker.sock:/var/run/docker.sock", `img@sha256:${"c".repeat(64)}`);
  assert.deepEqual(host.issues.map((i) => i.rule), ["ASK107"]);
  assert.match(host.issues[0].message, /--privileged.*--network host.*mounts host \/.*docker\.sock/);
  assert.equal(analyzeLaunch("podman", ["run", "--mount", "type=bind,source=/,target=/h", `i@sha256:${"c".repeat(64)}`]).issues[0].rule, "ASK107");
});

test("normalizeServers reads the formats of common clients", () => {
  assert.equal(normalizeServers({ mcpServers: { a: { command: "npx", args: ["x"] } } }, "claude")[0].transport, "stdio");
  assert.equal(normalizeServers({ servers: { a: { type: "http", url: "https://x.example" } } }, "vscode")[0].url, "https://x.example");
  assert.equal(normalizeServers({ mcp: { servers: { a: { command: "x" } } } }, "vscode").length, 1);
  assert.equal(normalizeServers({ "mcp.servers": { a: { command: "x" } } }, "vscode").length, 1);
  const oc = normalizeServers({ mcp: { a: { type: "local", command: ["npx", "-y", "p"] }, b: { type: "remote", url: "https://r.example" } } }, "opencode");
  assert.deepEqual(oc.map((s) => [s.command, s.args, s.transport]), [["npx", ["-y", "p"], "stdio"], [null, [], "http"]]);
  assert.equal(normalizeServers({ mcp_servers: { a: { command: "x" } } }, "codex").length, 1);
  const roo = normalizeServers({ mcpServers: { a: { command: "x", alwaysAllow: ["t"], disabled: true } } }, "roo")[0];
  assert.deepEqual([roo.autoApprove, roo.disabled], [["t"], true]);
  assert.equal(normalizeServers({ mcpServers: { a: { httpUrl: "https://g.example", trust: true } } }, "gemini")[0].trust, true);
  assert.deepEqual(normalizeServers(null, "x"), []);
  assert.deepEqual(normalizeServers({ mcpServers: [] }, "x"), []);
  assert.deepEqual(normalizeServers({ mcpServers: { a: null } }, "x"), []);
});

test("checkServer: URLs, secrets in URLs, filesystem roots, auto-approval, disabled servers", () => {
  const file = { rel: ".mcp.json" };
  const run = (s, text = "") => checkServer({ args: [], env: {}, headers: {}, ...s }, file, text, make).findings.map((f) => f.ruleId);
  assert.deepEqual(run({ name: "a", url: "http://remote.example/sse" }), ["ASK102"]);
  assert.deepEqual(run({ name: "a", url: "http://localhost:3000/mcp" }), []);
  assert.deepEqual(run({ name: "a", url: "https://remote.example/mcp" }), ["ASK103"]);
  assert.deepEqual(run({ name: "a", url: "https://user:pass@remote.example/mcp?api_key=abcdefabcdef1234" }).sort(), ["ASK103", "ASK105", "ASK105"]);
  assert.deepEqual(run({ name: "a", url: "https://remote.example/mcp?api_key=${KEY}" }), ["ASK103"]);
  assert.deepEqual(run({ name: "fs", command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem@0.6.2", "~"] }), ["ASK108"]);
  assert.deepEqual(run({ name: "fs", command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem@0.6.2", "./docs"] }), []);
  assert.deepEqual(run({ name: "a", command: "npx", args: ["p@1.0.0"], autoApprove: ["x"] }), ["ASK106"]);
  assert.deepEqual(run({ name: "a", command: "npx", args: ["p@1.0.0"], trust: true }), ["ASK106"]);
  assert.deepEqual(run({ name: "a", command: "npx", args: ["p"], disabled: true }), []);
  assert.deepEqual(run({ name: "a", url: "not a url" }), []);
});

test("server legs: known servers, word boundaries, overrides", () => {
  assert.deepEqual(serverLegs("gh", "npx @modelcontextprotocol/server-github").legs, ["untrusted", "private", "act"]);
  assert.equal(serverLegs("example-tool", "node example.js").known, false);
  assert.equal(serverLegs("feedback", "").known, false);
  assert.deepEqual(serverLegs("mine", "node x.js", { mine: ["private", "bogus"] }).legs, ["private"]);
  assert.deepEqual(serverLegs("brave-search", "").legs, ["untrusted"]);
});
