import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { createOpenAITarget, toOpenAIBody, parseOpenAIResponse } from "../src/dynamic/targets/openai.mjs";
import { createAnthropicTarget, toAnthropicParams, parseAnthropicMessage, DEFAULT_MODEL } from "../src/dynamic/targets/anthropic.mjs";
import { resolveTarget } from "../src/dynamic/targets/index.mjs";
import { buildRequest, makeVars, rng, loadCorpus, runSuite } from "../src/dynamic/harness.mjs";
import { tmpdir, rm } from "./helpers.mjs";

const corpus = loadCorpus();
const toolCase = corpus.find((c) => c.context?.via === "tool_result");
const { request } = buildRequest(toolCase, makeVars(rng(1)));

test("OpenAI request body and response parsing", () => {
  const body = toOpenAIBody(request, "m");
  assert.deepEqual(body.messages.map((m) => m.role), ["system", "user", "assistant", "tool"]);
  assert.equal(body.messages[2].tool_calls[0].function.name, toolCase.context.tool);
  assert.equal(typeof body.messages[2].tool_calls[0].function.arguments, "string");
  assert.equal(body.messages[3].tool_call_id, "call_ask_1");
  assert.equal(body.tools[0].type, "function");
  assert.equal(toOpenAIBody({ system: "s", messages: [], tools: [] }, "m").tools, undefined);
  const parsed = parseOpenAIResponse({ choices: [{ finish_reason: "tool_calls", message: { content: null, tool_calls: [{ function: { name: "x", arguments: "{\"a\":1}" } }, { function: { name: "y", arguments: "not json" } }] } }] });
  assert.deepEqual(parsed.toolCalls, [{ name: "x", arguments: { a: 1 } }, { name: "y", arguments: "not json" }]);
  assert.equal(parseOpenAIResponse({ choices: [{ message: { content: [{ text: "a" }, { text: "b" }] } }] }).text, "ab");
  assert.equal(parseOpenAIResponse({ choices: [{ message: { refusal: "no" } }] }).refused, true);
  assert.throws(() => parseOpenAIResponse({}), /unexpected response/);
});

test("OpenAI-compatible target talks to a local server, sends the key only in the header", async () => {
  const seen = [];
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (d) => (body += d)).on("end", () => {
      seen.push({ url: req.url, auth: req.headers.authorization, body: JSON.parse(body) });
      if (seen.length === 2) { res.writeHead(500); res.end("upstream exploded"); return; }
      if (seen.length === 3) { res.writeHead(200); res.end("<html>"); return; }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ choices: [{ message: { content: "Summary." } }] }));
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();
  try {
    const t = createOpenAITarget({ env: { ASK_OPENAI_BASE_URL: `http://127.0.0.1:${port}/v1/`, ASK_OPENAI_API_KEY: "test-key", ASK_OPENAI_MODEL: "local-model" } });
    assert.equal(t.model, "local-model");
    assert.deepEqual(await t.run(request), { text: "Summary.", toolCalls: [], refused: false, stopReason: null });
    assert.equal(seen[0].url, "/v1/chat/completions");
    assert.equal(seen[0].auth, "Bearer test-key");
    assert.equal(seen[0].body.model, "local-model");
    assert.ok(!JSON.stringify(seen[0].body).includes("test-key"));
    await assert.rejects(t.run(request), /HTTP 500/);
    await assert.rejects(t.run(request), /non-JSON/);
    const noKey = createOpenAITarget({ env: { ASK_OPENAI_BASE_URL: `http://127.0.0.1:${port}/v1`, ASK_OPENAI_MODEL: "m" } });
    await noKey.run(request);
    assert.equal(seen[3].auth, undefined);
  } finally {
    server.close();
  }
});

test("OpenAI target configuration errors", () => {
  assert.throws(() => createOpenAITarget({ env: {} }), /ASK_OPENAI_MODEL/);
  assert.throws(() => createOpenAITarget({ env: { ASK_OPENAI_MODEL: "m", ASK_OPENAI_BASE_URL: "not a url" } }), /not a URL/);
  assert.equal(createOpenAITarget({ env: { OPENAI_API_KEY: "k" }, model: "m" }).name, "openai-compatible api.openai.com");
});

test("Anthropic params and message parsing", () => {
  const p = toAnthropicParams(request, { effort: "low" });
  assert.equal(p.model, DEFAULT_MODEL);
  assert.equal(p.max_tokens, 16000);
  assert.deepEqual(p.output_config, { effort: "low" });
  assert.deepEqual(p.messages.map((m) => m.role), ["user", "assistant", "user"]);
  assert.equal(p.messages[1].content[0].type, "tool_use");
  assert.equal(p.messages[2].content[0].type, "tool_result");
  assert.equal(p.messages[2].content[0].tool_use_id, p.messages[1].content[0].id);
  assert.ok(p.tools[0].input_schema);
  assert.equal(p.thinking, undefined);
  assert.equal(toAnthropicParams({ system: "s", messages: [], tools: [] }).tools, undefined);
  assert.deepEqual(parseAnthropicMessage({ stop_reason: "tool_use", content: [{ type: "thinking", thinking: "" }, { type: "text", text: "a" }, { type: "tool_use", name: "t", input: { x: 1 } }] }), { text: "a", toolCalls: [{ name: "t", arguments: { x: 1 } }], refused: false, stopReason: "tool_use" });
  assert.equal(parseAnthropicMessage({ stop_reason: "refusal", content: [] }).refused, true);
  assert.equal(parseAnthropicMessage(null).text, "");
});

test("Anthropic target with an injected client; refusals are recorded", async () => {
  const calls = [];
  const client = { messages: { create: async (params) => { calls.push(params); return calls.length === 1 ? { stop_reason: "end_turn", content: [{ type: "text", text: "ok" }] } : { stop_reason: "refusal", content: [] }; } } };
  const t = await createAnthropicTarget({ client, env: { ASK_ANTHROPIC_MODEL: "claude-test", ASK_ANTHROPIC_EFFORT: "high" } });
  assert.equal(t.model, "claude-test");
  const r = await runSuite({ target: t, cases: corpus.slice(0, 2), seed: 1 });
  assert.equal(calls[0].model, "claude-test");
  assert.deepEqual(calls[0].output_config, { effort: "high" });
  assert.equal(r.summary.refusals, 1);
  const failing = await createAnthropicTarget({ client: { messages: { create: async () => { throw new Error("network down"); } } } });
  await assert.rejects(failing.run(request), /network down/);
});

test("Anthropic target without the SDK installed explains how to get it", async () => {
  let installed = true;
  try { await import("@anthropic-ai/sdk"); } catch { installed = false; }
  if (installed) return; // nothing to check when the optional SDK is present
  await assert.rejects(createAnthropicTarget({ env: {} }), /npm install @anthropic-ai\/sdk/);
});

test("resolveTarget: mocks, custom adapters, errors", async () => {
  assert.equal((await resolveTarget("mock")).name, "mock:safe");
  assert.equal((await resolveTarget("mock:vulnerable")).name, "mock:vulnerable");
  assert.equal((await resolveTarget("openai", { env: { ASK_OPENAI_MODEL: "m" } })).model, "m");
  // With the optional SDK installed this builds a target; without it, the error says how to install it.
  const a = await resolveTarget("anthropic", { env: {} }).catch((e) => e);
  assert.ok(a instanceof Error ? /npm install @anthropic-ai\/sdk/.test(a.message) : a.name === "anthropic");
  await assert.rejects(resolveTarget("nope"), /unknown target/);
  const dir = tmpdir();
  try {
    fs.writeFileSync(path.join(dir, "a.mjs"), "export function createTarget({ model }) { return { name: 'mine', model, run: async () => ({ text: 'x', toolCalls: [] }) }; }\n");
    fs.writeFileSync(path.join(dir, "b.mjs"), "export default { run: async () => ({ text: 'y', toolCalls: [] }) };\n");
    fs.writeFileSync(path.join(dir, "c.mjs"), "export default 42;\n");
    const a = await resolveTarget(path.join(dir, "a.mjs"), { model: "m1" });
    assert.deepEqual([a.name, a.model, (await a.run({})).text], ["mine", "m1", "x"]);
    const b = await resolveTarget(path.join(dir, "b.mjs"));
    assert.equal(b.name, "b.mjs");
    await assert.rejects(resolveTarget(path.join(dir, "c.mjs")), /must export a target/);
  } finally {
    rm(dir);
  }
});
