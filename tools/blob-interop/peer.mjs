// The web side of the encrypted-blob interop tests: the frontend's own
// lib/e2ee/media.ts and payload.ts (vendor/e2ee-web, byte for byte), run by
// Node with TypeScript type stripping and driven over stdio with one JSON
// request per line. Test data only; nothing leaves the process.
//
//   {"id":1,"op":"encrypt","pt":"<b64>"}                      -> {k, n, chunks}
//   {"id":2,"op":"encrypt","pt":"<b64>","k":"<b64>","n":"<b64>"} (fixed key and nonce)
//   {"id":3,"op":"decrypt","chunks":["<b64>"],"k":"<b64>","n":"<b64>"} -> {pt} or error code
//   {"id":4,"op":"parsePayload","json":"<payload JSON text>"}  -> parsed payload or null
//
// With "k" and "n", encryptMedia runs unchanged: the two random draws it
// makes (the key, then the nonce) are answered from the request instead of
// the system generator. Bytes travel as standard base64.
//
// Usage: node --experimental-strip-types tools/blob-interop/peer.mjs
//        node --experimental-strip-types tools/blob-interop/peer.mjs vectors <out.json>
import module from "node:module";
import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import path from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const web = path.resolve(here, "../../vendor/e2ee-web");

// The web's imports are extensionless ("./bytes"), as its bundler allows.
const withTs = (specifier, context) =>
  specifier.startsWith("./") && !path.extname(specifier) && context.parentURL?.startsWith(pathToFileURL(web).href)
    ? `${specifier}.ts`
    : specifier;
if (typeof module.registerHooks === "function") {
  module.registerHooks({
    resolve: (specifier, context, next) => next(withTs(specifier, context), context),
  });
} else {
  throw new Error("Node with module.registerHooks (22.15 or later) is needed");
}

const media = await import(pathToFileURL(path.join(web, "media.ts")).href);
const payload = await import(pathToFileURL(path.join(web, "payload.ts")).href);

const b64 = (bytes) => Buffer.from(bytes).toString("base64");
const unb64 = (s) => new Uint8Array(Buffer.from(s, "base64"));

const realRandom = globalThis.crypto.getRandomValues.bind(globalThis.crypto);
async function encrypt(pt, k, n) {
  if (k === undefined) {
    return media.encryptMedia(pt);
  }
  const draws = [k, n];
  globalThis.crypto.getRandomValues = (out) => {
    const next = draws.shift();
    if (!next || next.length !== out.length) {
      throw new Error("unexpected random draw");
    }
    out.set(next);
    return out;
  };
  try {
    return await media.encryptMedia(pt);
  } finally {
    globalThis.crypto.getRandomValues = realRandom;
  }
}

async function handle(req) {
  switch (req.op) {
    case "encrypt": {
      const sealed = await encrypt(
        unb64(req.pt),
        req.k === undefined ? undefined : unb64(req.k),
        req.n === undefined ? undefined : unb64(req.n),
      );
      return { k: b64(sealed.key), n: b64(sealed.nonce), chunks: sealed.chunks.map(b64) };
    }
    case "decrypt":
      try {
        return { pt: b64(await media.decryptMedia(req.chunks.map(unb64), unb64(req.k), unb64(req.n))) };
      } catch (error) {
        return { error: error?.code ?? String(error) };
      }
    case "parsePayload":
      return payload.parsePayload(JSON.parse(req.json));
    default:
      throw new Error(`unknown op ${req.op}`);
  }
}

// Static vectors for the Rust tests that run without Node.
async function vectors(out) {
  const pattern = (len) => Uint8Array.from({ length: len }, (_, i) => (i * 31 + 7) % 251);
  const sha = (b) => createHash("sha256").update(b).digest("hex");
  const k = Uint8Array.from({ length: 32 }, (_, i) => i);
  const n = Uint8Array.from({ length: 12 }, (_, i) => 0xa0 + i);
  const P = media.PLAINTEXT_CHUNK_BYTES;
  const cases = [];
  for (const len of [0, 1, 17, P - 1, P, P + 1, 2 * P + 1234]) {
    const sealed = await encrypt(pattern(len), k, n);
    cases.push({
      size: len,
      chunks: sealed.chunks.map((c) => ({
        len: c.length,
        sha256: sha(c),
        ...(c.length <= 64 ? { b64: b64(c) } : {}),
      })),
      ciphertext_sha256: sha(Buffer.concat(sealed.chunks)),
    });
  }
  const attachments = [];
  const base = {
    blob: `0x${"ab".repeat(16)}`,
    k: b64(k),
    n: b64(n),
    chunks: 1,
    mime: "image/png",
    size: 17,
    name: "a.png",
  };
  const variants = [
    ["minimal", base],
    ["dimensions", { ...base, w: 640, h: 480 }],
    ["null dimensions", { ...base, w: null, h: null }],
    ["r17 fields", { ...base, ct: { cid: "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku", sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", size: 33 }, pt_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", thumbhash: "1QcSHQRnh493V4dIh4eXh1h4kJUI" }],
    ["unicode name, 255 code points", { ...base, name: "\u{1F600}".repeat(255) }],
    ["name of 256 code points", { ...base, name: "a".repeat(256) }],
    ["mime of 255 UTF-16 units", { ...base, mime: "a".repeat(255) }],
    ["mime of 256 UTF-16 units", { ...base, mime: "a".repeat(256) }],
    ["zero chunks", { ...base, chunks: 0 }],
    ["fractional size", { ...base, size: 1.5 }],
    ["unsafe size", { ...base, size: 2 ** 53 }],
    ["negative width", { ...base, w: -1 }],
    ["string width", { ...base, w: "1" }],
    ["uppercase blob hex", { ...base, blob: `0x${"AB".repeat(16)}` }],
    ["short blob", { ...base, blob: `0x${"ab".repeat(15)}` }],
    ["bad base64 key", { ...base, k: "not base64!" }],
    ["missing name", (({ name, ...rest }) => rest)(base)],
  ];
  for (const [label, att] of variants) {
    const json = JSON.stringify({ v: 1, id: "0".repeat(32), ts: 1, t: "msg", text: "", att: [att] });
    const parsed = payload.parsePayload(JSON.parse(json));
    attachments.push({ label, input: att, web: parsed ? (parsed.att?.[0] ?? null) : null });
  }
  writeFileSync(
    out,
    JSON.stringify(
      {
        format: "e2ee-blob-v1-web-vectors",
        source: "vendor/e2ee-web (frontend lib/e2ee), tools/blob-interop/peer.mjs vectors",
        plaintext: "byte i of a plaintext of size n is (31 * i + 7) mod 251",
        k: b64(k),
        n: b64(n),
        plaintext_chunk_bytes: P,
        cases,
        attachments,
      },
      null,
      2,
    ) + "\n",
  );
}

if (process.argv[2] === "vectors") {
  await vectors(process.argv[3]);
} else {
  const rl = createInterface({ input: process.stdin });
  rl.on("line", async (line) => {
    let req;
    try {
      req = JSON.parse(line);
      const result = await handle(req);
      process.stdout.write(JSON.stringify({ id: req.id, ok: true, result: result ?? null }) + "\n");
    } catch (error) {
      process.stdout.write(JSON.stringify({ id: req?.id ?? null, ok: false, error: String(error) }) + "\n");
    }
  });
  process.stdout.write(JSON.stringify({ ready: true }) + "\n");
}
