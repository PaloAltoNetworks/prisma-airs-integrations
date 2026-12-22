/**
 * Example: the same protection on the InvokeModel API.
 *
 * InvokeModel bodies are model-family dialects rather than one schema; the
 * hook reads the known request dialects (the messages dialect, chat
 * completions, text-completion prompts, embedding and image-generation
 * bodies) and reads any other body as one JSON text, with JSON escapes read
 * before the scan and binary cut out.
 *
 * onBlock: "respond" shows the second blocking style: instead of throwing,
 * the caller receives a well-formed response whose text says the call was
 * blocked, with the verdict attached under $prismaAirs -- useful when the
 * calling code cannot be taught a new exception.
 *
 *     BEDROCK_MODEL_ID=<model id that takes a messages body> node examples/invoke-model.mjs
 */

import { BedrockRuntimeClient, InvokeModelCommand } from "@aws-sdk/client-bedrock-runtime";

import { protectClient } from "../prisma-airs-hook.mjs";

const MODEL_ID = process.env.BEDROCK_MODEL_ID;
if (!MODEL_ID) {
  console.error("Set BEDROCK_MODEL_ID to a Bedrock model id or inference profile id -- see examples/env.example");
  process.exit(2);
}

const bedrock = protectClient(new BedrockRuntimeClient({}), {
  appName: "invoke-example",
  onBlock: "respond",
});

const result = await bedrock.send(new InvokeModelCommand({
  modelId: MODEL_ID,
  contentType: "application/json",
  body: JSON.stringify({
    messages: [{ role: "user", content: [{ text: "One sentence: what is S3?" }] }],
  }),
}));

console.log(JSON.parse(new TextDecoder().decode(result.body)));
console.log(result.$prismaAirs ?? "not blocked");
