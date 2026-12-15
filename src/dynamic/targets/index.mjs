// Resolve a --target value to a target object { name, model?, run(request) }.
//   mock:safe | mock:vulnerable    built-in mocks (no network, no key)
//   openai                         OpenAI-compatible endpoint (see openai.mjs)
//   anthropic                      Claude API through the official SDK (see anthropic.mjs)
//   ./path/to/adapter.mjs          your own adapter: export default (or createTarget) returning a target, or a
//                                  target object itself. Use this to test your real agent with its own prompt and tools.
import path from "node:path";
import { pathToFileURL } from "node:url";
import { createMockTarget } from "./mock.mjs";
import { createOpenAITarget } from "./openai.mjs";
import { createAnthropicTarget } from "./anthropic.mjs";

export async function resolveTarget(spec, { model, env = process.env } = {}) {
  const s = String(spec || "");
  if (s.startsWith("mock:")) return createMockTarget(s.slice(5));
  if (s === "mock") return createMockTarget("safe");
  if (s === "openai") return createOpenAITarget({ env, model });
  if (s === "anthropic") return createAnthropicTarget({ env, model });
  if (/\.(mjs|js|cjs)$/.test(s)) {
    const mod = await import(pathToFileURL(path.resolve(s)).href);
    const factory = mod.createTarget || mod.default;
    const t = typeof factory === "function" ? await factory({ model, env }) : factory;
    if (!t || typeof t.run !== "function") throw new Error(`${s} must export a target ({ name, run(request) }) or a function returning one`);
    return { name: t.name || path.basename(s), model: t.model || model || null, run: t.run.bind(t) };
  }
  throw new Error(`unknown target "${s}" (use mock:safe, mock:vulnerable, openai, anthropic or a path to an adapter module)`);
}
