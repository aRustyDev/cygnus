import { createServer } from "node:http";
import { timingSafeEqual } from "node:crypto";
import sdk from "@1password/sdk";
import { readJsonBody } from "./body.mjs";
import { createStageQueue } from "./stage-queue.mjs";
import { readStagedMetadata } from "./item-metadata.mjs";
import { stageInBoundVault } from "./bound-stage.mjs";

const vaultId = process.env.OP_VAULT_ID;
const token = process.env.OP_SERVICE_ACCOUNT_TOKEN;
const generationProtected = process.env.OP_GENERATION_PROTECTED === "true";
const containerKey = process.env.OP_GENERATION_CONTAINER_KEY;
function canonicalKey(value) {
  return typeof value === "string" && /^[A-Za-z0-9+/]{43}=$/.test(value) && Buffer.from(value, "base64").length === 32 && Buffer.from(value, "base64").toString("base64") === value;
}
if (generationProtected && !canonicalKey(containerKey)) throw new Error("generation container key unavailable");
function authorizedContainerKey(candidate) {
  return canonicalKey(candidate) && timingSafeEqual(Buffer.from(candidate, "base64"), Buffer.from(containerKey, "base64"));
}
if (!vaultId || !token) throw new Error("1Password adapter is not configured");

const client = await sdk.createClient({
  auth: token,
  integrationName: "Cygnus",
  integrationVersion: "v0.1.0",
});

const titleFor = (operationId) => `cygnus:${operationId}`;

async function find(operationId) {
  if (typeof operationId !== "string" || !/^[a-zA-Z0-9-]{1,128}$/.test(operationId)) {
    throw new Error("invalid operation ID");
  }
  const items = await client.items.list(vaultId);
  const matches = items.filter((item) => item.title === titleFor(operationId) && item.state === "active");
  if (matches.length > 1) throw new Error("ambiguous staged operation");
  return matches.length === 1 ? { itemId: matches[0].id } : null;
}

async function stage(input) {
  if (typeof input.path !== "string" || !input.path || !Number.isSafeInteger(input.version) || input.version < 1 ||
      !input.data || typeof input.data !== "object" || Array.isArray(input.data)) {
    throw new Error("invalid staged version");
  }
  const existing = await find(input.operationId);
  if (existing) {
    const item = await client.items.get(vaultId, existing.itemId);
    const fields = Object.fromEntries(item.fields.map((field) => [field.id, field.value]));
    if (fields.path !== input.path || fields.version !== String(input.version) || fields.data !== JSON.stringify(input.data)) {
      throw new Error("staged operation differs from existing item");
    }
    return existing;
  }
  const item = await client.items.create({
    title: titleFor(input.operationId),
    category: sdk.ItemCategory.SecureNote,
    vaultId,
    tags: ["cygnus-managed"],
    fields: [
      { id: "operationId", title: "Operation ID", fieldType: sdk.ItemFieldType.Text, value: input.operationId },
      { id: "path", title: "Path", fieldType: sdk.ItemFieldType.Text, value: input.path },
      { id: "version", title: "Version", fieldType: sdk.ItemFieldType.Text, value: String(input.version) },
      { id: "data", title: "Secret data", fieldType: sdk.ItemFieldType.Concealed, value: JSON.stringify(input.data) },
    ],
  });
  return { itemId: item.id };
}

async function read(itemId) {
  if (typeof itemId !== "string" || !itemId) throw new Error("invalid item ID");
  const item = await client.items.get(vaultId, itemId);
  if (!item.tags.includes("cygnus-managed")) throw new Error("item is not managed by Cygnus");
  const fields = item.fields.filter((field) => field.id === "data" && field.fieldType === sdk.ItemFieldType.Concealed);
  if (fields.length !== 1) throw new Error("invalid managed item");
  const data = JSON.parse(fields[0].value);
  if (!data || typeof data !== "object" || Array.isArray(data)) throw new Error("invalid managed item data");
  return { data };
}

// Used by the isolated v2 bridge only. Validate unique item metadata as well
// as the concealed payload; do not trust a title-only search result.
async function readStaged(itemId) {
  if (typeof itemId !== "string" || !itemId || itemId.length > 512) throw new Error("invalid item ID");
  const item = await client.items.get(vaultId, itemId);
  return readStagedMetadata(item,sdk.ItemFieldType,itemId);
}

// Serialize creation inside the bridge so simultaneous attempts see the same item.
const stageQueue = createStageQueue();
async function serializedStage(input) { return stageQueue(() => stage(input)); }
// Local-process ordering only. This cannot prove an in-flight remote create
// did not outlive a container restart or a request waiting outside the queue.
async function findAfterLocalStage(input) { return stageQueue(() => find(input.operationId)); }

createServer(async (request, response) => {
  response.setHeader("Cache-Control", "no-store");
  if (request.method === "GET" && request.url === "/health") {
    response.writeHead(200).end();
    return;
  }
  response.setHeader("Content-Type", "application/json");
  if (request.method !== "POST" || !["/stage", "/stage-bound", "/read-staged-bound", "/find", "/find-after-local-stage", "/read", "/read-staged"].includes(request.url)) {
    response.writeHead(404).end(JSON.stringify({ error: "not found" }));
    return;
  }
  // Even a direct container request must not use the legacy stage route when
  // this container was started with the successor credential.
  if ((request.url === "/stage" && generationProtected) || (["/stage-bound", "/read-staged-bound"].includes(request.url) && !generationProtected) || (generationProtected && !authorizedContainerKey(request.headers["x-cygnus-container-key"]))) {
    response.writeHead(404).end(JSON.stringify({ error: "not found" }));
    return;
  }
  try {
    const input = await readJsonBody(request);
    let result;
    if (request.url === "/stage") result = await serializedStage(input);
    // The caller must already have obtained a generation claim. The runtime
    // vault comparison ensures a surviving old container cannot write a
    // different target after the Worker configuration changes.
    if (request.url === "/stage-bound") {
      result = await stageInBoundVault(vaultId, input, serializedStage);
    }
    if (request.url === "/read-staged-bound") result = await stageInBoundVault(vaultId, input, x => readStaged(x.itemId));
    if (request.url === "/find") result = await find(input.operationId);
    if (request.url === "/find-after-local-stage") result = await findAfterLocalStage(input);
    if (request.url === "/read") result = await read(input.itemId);
    if (request.url === "/read-staged") result = await readStaged(input.itemId);
    response.writeHead(200).end(JSON.stringify(result));
  } catch {
    // SDK errors can include sensitive data, so never propagate them.
    response.writeHead(503).end(JSON.stringify({ error: "1Password operation failed or requires reconciliation" }));
  }
}).listen(8080, "0.0.0.0");
