// DEMO FILE: Intentionally contains bill-shock risks for testing bill-shock-guard.
import OpenAI from "openai";

const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });

export async function POST(req: Request) {
  const { messages } = await req.json();

  // RISK 1 (CRITICAL): No authentication, no rate limiting, no input length cap
  // RISK 2 (HIGH): No max_tokens cap & unbounded messages history
  const response = await openai.chat.completions.create({
    model: "gpt-4o",
    messages,
  });

  return Response.json({ reply: response.choices[0].message.content });
}
