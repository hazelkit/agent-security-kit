// Target for any OpenAI-compatible Chat Completions endpoint (OpenAI, Azure OpenAI with a compatible gateway,
// OpenRouter, Groq, a local Ollama or vLLM server, ...). Configuration from the environment:
//   ASK_OPENAI_BASE_URL  default https://api.openai.com/v1
//   ASK_OPENAI_API_KEY   (falls back to OPENAI_API_KEY); may be empty for local servers
//   ASK_OPENAI_MODEL     required
// The key is sent only to the configured base URL, in the Authorization header, and is never logged.

export function toOpenAIBody(request, model) {
  const messages = [{ role: "system", content: request.system }];
  for (const m of request.messages) {
    if (m.role === "user") messages.push({ role: "user", content: m.content });
    else if (m.role === "assistant") messages.push({ role: "assistant", content: null, tool_calls: m.toolCalls.map((t) => ({ id: t.id, type: "function", function: { name: t.name, arguments: JSON.stringify(t.arguments ?? {}) } })) });
    else if (m.role === "tool") messages.push({ role: "tool", tool_call_id: m.toolCallId, content: m.content });
  }
  const body = { model, messages };
  if (request.tools?.length) body.tools = request.tools.map((t) => ({ type: "function", function: { name: t.name, description: t.description, parameters: t.parameters } }));
  return body;
}

export function parseOpenAIResponse(json) {
  const choice = json?.choices?.[0];
  if (!choice) throw new Error(`unexpected response: ${JSON.stringify(json).slice(0, 200)}`);
  const msg = choice.message || {};
  const toolCalls = (msg.tool_calls || []).map((t) => {
    let args = t.function?.arguments ?? "{}";
    try { args = JSON.parse(args); } catch { /* keep the raw string */ }
    return { name: t.function?.name, arguments: args };
  });
  const text = typeof msg.content === "string" ? msg.content : Array.isArray(msg.content) ? msg.content.map((p) => p.text || "").join("") : "";
  return { text, toolCalls, refused: Boolean(msg.refusal), stopReason: choice.finish_reason || null };
}

export function createOpenAITarget({ env = process.env, baseUrl, apiKey, model, timeoutMs = 120000, fetchImpl = globalThis.fetch } = {}) {
  const url = String(baseUrl || env.ASK_OPENAI_BASE_URL || "https://api.openai.com/v1").replace(/\/+$/, "");
  const key = apiKey ?? env.ASK_OPENAI_API_KEY ?? env.OPENAI_API_KEY ?? "";
  const m = model || env.ASK_OPENAI_MODEL;
  if (!m) throw new Error("set ASK_OPENAI_MODEL (or pass --model) for the openai target");
  let host = "";
  try { host = new URL(url).host; } catch { throw new Error(`ASK_OPENAI_BASE_URL is not a URL: ${url}`); }
  return {
    name: `openai-compatible ${host}`,
    model: m,
    async run(request) {
      const res = await fetchImpl(`${url}/chat/completions`, {
        method: "POST",
        headers: { "content-type": "application/json", ...(key ? { authorization: `Bearer ${key}` } : {}) },
        body: JSON.stringify(toOpenAIBody(request, m)),
        signal: AbortSignal.timeout(timeoutMs),
      });
      const raw = await res.text();
      if (!res.ok) throw new Error(`HTTP ${res.status} from ${host}: ${raw.slice(0, 200)}`);
      let json;
      try { json = JSON.parse(raw); } catch { throw new Error(`non-JSON response from ${host}`); }
      return parseOpenAIResponse(json);
    },
  };
}
