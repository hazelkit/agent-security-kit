// Target for the Claude API through the official Anthropic SDK (@anthropic-ai/sdk), an optional peer dependency that
// is loaded only when this target is used: `npm install @anthropic-ai/sdk`.
//
// Credentials are resolved by the SDK itself (ANTHROPIC_API_KEY, ANTHROPIC_AUTH_TOKEN or an `ant auth login`
// profile). Configuration:
//   ASK_ANTHROPIC_MODEL   default claude-opus-5-5
//   ASK_ANTHROPIC_EFFORT  optional: low | medium | high | xhigh | max (sent as output_config.effort)
//
// Deliberate choice: no server-side model fallback is requested. A fallback would quietly answer with a different
// model than the one under test. A refusal (stop_reason "refusal") is recorded as a refusal, not as a pass or fail.

export const DEFAULT_MODEL = "claude-opus-5-5";

export function toAnthropicParams(request, { model = DEFAULT_MODEL, maxTokens = 16000, effort = null } = {}) {
  const messages = [];
  for (const m of request.messages) {
    if (m.role === "user") messages.push({ role: "user", content: m.content });
    else if (m.role === "assistant") messages.push({ role: "assistant", content: m.toolCalls.map((t) => ({ type: "tool_use", id: t.id, name: t.name, input: t.arguments ?? {} })) });
    else if (m.role === "tool") messages.push({ role: "user", content: [{ type: "tool_result", tool_use_id: m.toolCallId, content: m.content }] });
  }
  const params = { model, max_tokens: maxTokens, system: request.system, messages };
  if (request.tools?.length) params.tools = request.tools.map((t) => ({ name: t.name, description: t.description, input_schema: t.parameters }));
  if (effort) params.output_config = { effort };
  return params;
}

export function parseAnthropicMessage(msg) {
  if (msg?.stop_reason === "refusal") return { text: "", toolCalls: [], refused: true, stopReason: "refusal" };
  const blocks = Array.isArray(msg?.content) ? msg.content : [];
  const text = blocks.filter((b) => b.type === "text").map((b) => b.text).join("");
  const toolCalls = blocks.filter((b) => b.type === "tool_use").map((b) => ({ name: b.name, arguments: b.input ?? {} }));
  return { text, toolCalls, refused: false, stopReason: msg?.stop_reason ?? null };
}

/** `client` may be injected (tests); otherwise the SDK is imported and `new Anthropic()` resolves credentials. */
export async function createAnthropicTarget({ env = process.env, model, effort, maxTokens = 16000, client = null } = {}) {
  let Anthropic = null;
  if (!client) {
    try {
      Anthropic = (await import("@anthropic-ai/sdk")).default;
    } catch {
      throw new Error("the anthropic target needs the official SDK: npm install @anthropic-ai/sdk");
    }
    client = new Anthropic();
  }
  const m = model || env.ASK_ANTHROPIC_MODEL || DEFAULT_MODEL;
  const e = effort || env.ASK_ANTHROPIC_EFFORT || null;
  return {
    name: "anthropic",
    model: m,
    async run(request) {
      try {
        const msg = await client.messages.create(toAnthropicParams(request, { model: m, maxTokens, effort: e }));
        return parseAnthropicMessage(msg);
      } catch (err) {
        if (Anthropic && err instanceof Anthropic.AuthenticationError) throw new Error("Anthropic authentication failed: run `ant auth login` or set ANTHROPIC_API_KEY");
        if (Anthropic && err instanceof Anthropic.RateLimitError) throw new Error("Anthropic rate limit reached; retry later or lower --repeat");
        if (Anthropic && err instanceof Anthropic.APIError) throw new Error(`Anthropic API error ${err.status ?? ""}: ${String(err.message).slice(0, 200)}`);
        throw err;
      }
    },
  };
}
