// Run by gen-vectors.mjs inside a scratch directory that holds the frontend's
// and backend's sources at their pinned commits (see gen-vectors.mjs).
// Prints the vector file on stdout; throws on any disagreement.
import { createPrivateKey, sign as edSign } from "node:crypto";
import { createRequire } from "node:module";
import { computeInterimEventId } from "./fe/interim-event";
import { canonicalizeBody } from "./fe/canonical-json";
import {
  canonicalizeEventBody,
  computeDeviceEventId,
  verifyEd25519EventSignature,
} from "./be/src/api-serverless/src/device-signing/device-event";

const require = createRequire(import.meta.url);
const { ethers } = require("ethers");
const viemVersion: string = require("viem/package.json").version;

// RFC 8032 section 7.1 test 1: a public test key, never a real device.
const SEED = Buffer.from("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "hex");
const DEVICE_KEY = "0xd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
// The DN1 vectors' grant id: EIP-191 hash of "example grant message". One
// value for every case, so the file holds no key-like values beyond the two
// public ones the repository's gitleaks allowlist names.
const AUTH_REF = ethers.hashMessage("example grant message");
const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const privateKey = createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, SEED]), format: "der", type: "pkcs8" });

// Deterministic PRNG (mulberry32), so the file only changes when a source does.
let state = 0x6529_0001;
const rand = (): number => {
  state = (state + 0x6d2b79f5) | 0;
  let t = state;
  t = Math.imul(t ^ (t >>> 15), t | 1);
  t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
};
const pick = <T>(xs: readonly T[]): T => xs[Math.floor(rand() * xs.length)];
const int = (lo: number, hi: number): number => lo + Math.floor(rand() * (hi - lo + 1));
const hex = (bytes: number): string =>
  "0x" + Array.from({ length: bytes }, () => int(0, 255).toString(16).padStart(2, "0")).join("");
const uuid = (): string => {
  const h = hex(16).slice(2);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-8${h.slice(17, 20)}-${h.slice(20, 32)}`;
};

// Characters that stress escaping, UTF-8 width and UTF-16 key order.
const ATOMS = [
  "gm", "a", "Z", " ", "0", "~", "\"", "\\", "/", "\n", "\r", "\t", "\b", "\f", "\u0000", "\u0001", "\u001f",
  "\u007f", "\u0080", "é", "ß", "€", " ", " ", " ", "​", "﻿", "�", "￿",
  "ラザルス", "中文", "한국어", "עברית", "العربية", "é", "😀", "🏳️‍🌈", "👨‍👩‍👧", "𝔘", "😀x",
];
const str = (max: number): string => Array.from({ length: int(0, max) }, () => pick(ATOMS)).join("");
const NUMBERS = [
  0, -0, 1, -1, 7, 42, 2 ** 31, 2 ** 32, 2 ** 53 - 1, 2 ** 53, 2 ** 53 + 2, -(2 ** 53), 0.1, 0.5, 1.5, -2.25,
  123.456, 0.1 + 0.2, 1e-7, 1.5e-7, 1e20, 1e21, 1.7976931348623157e308, 5e-324, -1e-300, 4.35, 1 / 3,
];
const value = (depth: number): unknown => {
  const r = rand();
  if (depth <= 0 || r < 0.35) {
    return pick<unknown>([null, true, false, pick(NUMBERS), str(6), int(-1000, 1000)]);
  }
  if (r < 0.65) return Array.from({ length: int(0, 4) }, () => value(depth - 1));
  const o: Record<string, unknown> = {};
  for (let i = int(0, 5); i > 0; i -= 1) o[str(3) || "k"] = value(depth - 1);
  return o;
};

const WAVE = "4a1e0e2c-7a7d-4b38-9c0b-2f1d6d1c9a10";
const dropBody = (wave: string, replyTo: string | null): Record<string, unknown> => {
  const body: Record<string, unknown> = {
    wave_id: wave,
    title: rand() < 0.2 ? str(8) : null,
    parts: Array.from({ length: int(1, 3) }, () => ({
      content: str(30),
      media: rand() < 0.3 ? [{ url: `https://d3lqz0a4bldqgf.cloudfront.net/drops/${uuid()}.png`, mime_type: "image/png" }] : [],
      quoted_drop: rand() < 0.1 ? { drop_id: uuid(), drop_part_id: 1 } : null,
    })),
    referenced_nfts: rand() < 0.2 ? [{ contract: hex(20), token: String(int(1, 500)), name: str(4) }] : [],
    mentioned_users: rand() < 0.2 ? [{ mentioned_profile_id: uuid(), handle_in_content: str(4) }] : [],
    metadata: rand() < 0.3 ? [{ data_key: str(3), data_value: str(5) }] : [],
    reply_to: replyTo ? { drop_id: replyTo, drop_part_id: int(1, 3) } : null,
    signature: null,
    is_safe_signature: false,
    signer_address: hex(20),
    drop_type: pick(["CHAT", "CHAT", "PARTICIPATORY"]),
    hide_link_preview: rand() < 0.5,
  };
  if (rand() < 0.5) body.client_drop_id = uuid();
  if (rand() < 0.15) body.extra = value(3);
  return body;
};

interface Case {
  name: string;
  kind: number;
  wave: string;
  author: string;
  seq: number;
  claimedTime: number;
  refs: string[];
  body: unknown;
}

const cases: Case[] = [];
const add = (c: Omit<Case, "author"> & { author?: string }) =>
  cases.push({ author: "0x1111111111111111111111111111111111111111", ...c });

// Fixed edge cases first.
add({ name: "post", kind: 1, wave: WAVE, seq: 1_760_000_000_000, claimedTime: 1_760_000_000_123, refs: [], body: dropBody(WAVE, null) });
add({ name: "reply", kind: 1, wave: WAVE, seq: 1_760_000_000_001, claimedTime: 1_760_000_000_124, refs: [uuid()], body: dropBody(WAVE, uuid()) });
add({ name: "edit", kind: 2, wave: WAVE, seq: 1_760_000_000_002, claimedTime: 1_760_000_000_125, refs: [uuid()], body: dropBody(WAVE, null) });
add({ name: "tombstone (no body)", kind: 3, wave: WAVE, seq: 1_760_000_000_003, claimedTime: 1_760_000_000_126, refs: [uuid()], body: null });
add({ name: "react on", kind: 4, wave: WAVE, seq: 1_760_000_000_004, claimedTime: 1_760_000_000_127, refs: [uuid()], body: { on: true, reaction: ":+1:" } });
add({ name: "react off", kind: 4, wave: WAVE, seq: 1_760_000_000_005, claimedTime: 1_760_000_000_128, refs: [uuid()], body: { on: false } });
add({ name: "react emoji", kind: 4, wave: WAVE, seq: 1_760_000_000_006, claimedTime: 1_760_000_000_129, refs: [uuid()], body: { on: true, reaction: "🏳️‍🌈" } });
add({ name: "zero seq and time", kind: 1, wave: WAVE, seq: 0, claimedTime: 0, refs: [], body: {} });
add({ name: "max safe seq and time", kind: 1, wave: WAVE, seq: Number.MAX_SAFE_INTEGER, claimedTime: Number.MAX_SAFE_INTEGER, refs: [], body: [] });
add({ name: "empty wave string", kind: 1, wave: "", seq: 1, claimedTime: 1, refs: [], body: { a: 1 } });
add({ name: "unicode wave and refs", kind: 1, wave: "wave ラザルス 😀", seq: 2, claimedTime: 2, refs: ["", "ref é", "😀", "a".repeat(200)], body: { b: [1, 2, 3] } });
add({ name: "checksummed author", kind: 1, wave: WAVE, seq: 3, claimedTime: 3, refs: [], body: { c: true }, author: ethers.getAddress("0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266") });
add({
  name: "numbers in JS form", kind: 1, wave: WAVE, seq: 4, claimedTime: 4, refs: [],
  body: { n: NUMBERS, nested: { "-0": -0, big: 1e21, small: 1e-7, third: 1 / 3 } },
});
add({
  name: "UTF-16 key order", kind: 1, wave: WAVE, seq: 5, claimedTime: 5, refs: [],
  // U+FFFF sorts after the emoji's high surrogate (D83D) in UTF-16 order, before it in code-point order.
  body: { "￿": 1, "😀": 2, "é": 3, "e": 4, "E": 5, "": 6, "\u0000": 7, "a\u0000": 8, "ab": 9, "a": 10 },
});
add({ name: "escapes", kind: 1, wave: WAVE, seq: 6, claimedTime: 6, refs: [], body: { s: ATOMS.join("") } });
add({ name: "large body", kind: 1, wave: WAVE, seq: 7, claimedTime: 7, refs: [], body: { parts: Array.from({ length: 40 }, (_, i) => ({ content: `${i} ${"ラザルス😀 ".repeat(60)}` })) } });
add({ name: "deep nesting", kind: 1, wave: WAVE, seq: 8, claimedTime: 8, refs: [], body: { a: [[[[[{ b: [[[{}]]] }]]]]] } });

// Then seeded random cases of every kind.
for (let i = 0; i < 400; i += 1) {
  const kind = pick([1, 1, 1, 2, 2, 3, 4]);
  const wave = rand() < 0.9 ? uuid() : str(6);
  const target = uuid();
  const refs = kind === 1 ? (rand() < 0.4 ? [target] : []) : [target];
  const body =
    kind === 3 ? null
    : kind === 4 ? (rand() < 0.7 ? { on: true, reaction: pick([":+1:", ":fire:", "😀", ":heart:", str(4) || "x"]) } : { on: false })
    : rand() < 0.85 ? dropBody(wave, kind === 1 && refs.length ? target : null)
    : value(5);
  const seq = int(1, 2 ** 31) * 1000 + int(0, 999);
  add({ name: `random ${i}`, kind, wave, seq, claimedTime: seq + int(0, 600_000), refs, body: body as unknown });
}

const out = cases.map((c) => {
  // The server canonicalizes the parsed request body; the web its wire form.
  const wire = c.body === null ? null : JSON.stringify(c.body);
  const feBody = canonicalizeBody(c.body === null ? null : (c.body as object));
  const beBody = canonicalizeEventBody(wire === null ? null : JSON.parse(wire));
  if (feBody.canonical !== beBody.canonical || feBody.bodyHash !== beBody.bodyHash || feBody.bodySize !== beBody.bodySize) {
    throw new Error(`canonical body differs: ${c.name}`);
  }
  const fields = {
    kind: c.kind,
    kindVersion: 1,
    wave: c.wave,
    author: c.author,
    keyType: 2,
    deviceKey: DEVICE_KEY,
    authRef: AUTH_REF,
    seq: c.seq,
    anchor: 0,
    claimedTime: c.claimedTime,
    refs: c.refs,
    bodyHash: feBody.bodyHash,
    bodySize: feBody.bodySize,
  };
  const feId = computeInterimEventId(fields).toLowerCase();
  const beId = computeDeviceEventId(fields as never).toLowerCase();
  if (feId !== beId) throw new Error(`event id differs: ${c.name}`);
  const signature = "0x" + edSign(null, Buffer.from(feId.slice(2), "hex"), privateKey).toString("hex");
  if (!verifyEd25519EventSignature({ deviceKey: DEVICE_KEY, eventId: feId, signature })) {
    throw new Error(`backend rejects the signature: ${c.name}`);
  }
  return {
    name: c.name,
    kind: fields.kind,
    kind_version: fields.kindVersion,
    wave: fields.wave,
    author: fields.author,
    key_type: fields.keyType,
    seq: fields.seq,
    anchor: fields.anchor,
    claimed_time: fields.claimedTime,
    refs: fields.refs,
    body_wire: wire,
    body_canonical: feBody.canonical,
    body_hash: feBody.bodyHash,
    body_size: feBody.bodySize,
    event_id: feId,
    signature,
  };
});

const header = {
  format: "6529.interim-event-vectors.v1",
  note: "Generated by tools/event-vectors/gen-vectors.mjs; do not edit. Every value agrees between both sources.",
  sources: {
    frontend: { commit: process.env.FE_COMMIT, files: ["lib/device-signing/interim-event.ts", "lib/device-signing/canonical-json.ts"], viem: viemVersion },
    backend: { commit: process.env.BE_COMMIT, files: ["src/api-serverless/src/device-signing/device-event.ts", "src/profile-cms/protocol/v1/canonical-json.ts"], ethers: process.env.ETHERS },
  },
  signer: "RFC 8032 section 7.1 test 1 (public test key)",
  // The same in every case: written once, so the file holds each only once.
  device_key: DEVICE_KEY,
  auth_ref: AUTH_REF,
};
// One case per line keeps diffs readable when a source changes.
const head = JSON.stringify(header, null, 1).replace(/\n}$/, "");
const lines = out.map((c) => "  " + JSON.stringify(c)).join(",\n");
process.stdout.write(`${head},\n "cases": [\n${lines}\n ]\n}\n`);
