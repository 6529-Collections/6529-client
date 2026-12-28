// Generates crates/events/tests/vectors/interim-v1/events.json: interim
// signed-event (D111) vectors computed by BOTH TypeScript implementations
// that are live on 6529.io, so the Rust codec is checked against each of them
// without Node at test time:
//
//   - the frontend's lib/device-signing/interim-event.ts and canonical-json.ts
//     (viem), which signs every web post;
//   - the backend's src/api-serverless/src/device-signing/device-event.ts and
//     src/profile-cms/protocol/v1/canonical-json.ts (ethers), which checks
//     every signed write.
//
// The generator refuses to write a vector on which the two disagree. Both
// sources are read with `git show <ref>:<path>` from the given checkouts (no
// working-tree edits are picked up), and the output names both commits.
// Signatures use the RFC 8032 test 1 seed; nothing here is a real key.
//
//   node tools/event-vectors/gen-vectors.mjs --frontend <frontend checkout> \
//     --backend <backend checkout> [--ref origin/main] \
//     > crates/events/tests/vectors/interim-v1/events.json
//
// Needs the frontend checkout's installed node_modules (tsx, viem, ethers);
// the backend pins the same ethers version, which is checked.
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const arg = (name, fallback) => {
  const i = process.argv.indexOf(`--${name}`);
  if (i >= 0 && process.argv[i + 1]) return process.argv[i + 1];
  if (fallback !== undefined) return fallback;
  throw new Error(`--${name} is required`);
};
const fe = path.resolve(arg("frontend"));
const be = path.resolve(arg("backend"));
const ref = arg("ref", "origin/main");
const git = (repo, ...args) => execFileSync("git", ["-C", repo, ...args], { encoding: "utf8", maxBuffer: 1 << 26 });

const FILES = [
  [fe, "lib/device-signing/interim-event.ts", "fe/interim-event.ts"],
  [fe, "lib/device-signing/canonical-json.ts", "fe/canonical-json.ts"],
  [be, "src/api-serverless/src/device-signing/device-event.ts", "be/src/api-serverless/src/device-signing/device-event.ts"],
  [be, "src/profile-cms/protocol/v1/canonical-json.ts", "be/src/profile-cms/protocol/v1/canonical-json.ts"],
];
const ethersPin = (repo) => JSON.parse(git(repo, "show", `${ref}:package.json`)).dependencies.ethers.replace(/^[\^~]/, "");
if (ethersPin(fe) !== ethersPin(be)) throw new Error(`ethers differs: frontend ${ethersPin(fe)}, backend ${ethersPin(be)}`);

const work = mkdtempSync(path.join(os.tmpdir(), "event-vectors-"));
try {
  for (const [repo, src, dst] of FILES) {
    mkdirSync(path.dirname(path.join(work, dst)), { recursive: true });
    writeFileSync(path.join(work, dst), git(repo, "show", `${ref}:${src}`));
  }
  symlinkSync(path.join(fe, "node_modules"), path.join(work, "node_modules"), "junction");
  writeFileSync(path.join(work, "package.json"), JSON.stringify({ type: "module" }));
  writeFileSync(path.join(work, "tsconfig.json"), JSON.stringify({
    compilerOptions: { baseUrl: ".", paths: { "@/*": ["be/src/*"] }, module: "esnext", moduleResolution: "bundler", target: "es2022", strict: true },
  }));
  writeFileSync(path.join(work, "run.ts"), readFileSync(path.join(here, "run.ts")));
  const tsx = path.join(fe, "node_modules", ".bin", process.platform === "win32" ? "tsx.CMD" : "tsx");
  const r = spawnSync(tsx, ["--tsconfig", path.join(work, "tsconfig.json"), path.join(work, "run.ts")], {
    cwd: work, encoding: "utf8", maxBuffer: 1 << 28, shell: process.platform === "win32",
    env: { ...process.env, FE_COMMIT: git(fe, "rev-parse", ref).trim(), BE_COMMIT: git(be, "rev-parse", ref).trim(), ETHERS: ethersPin(fe) },
  });
  if (r.status !== 0) throw new Error(`generator failed:\n${r.stderr}`);
  process.stdout.write(r.stdout);
} finally {
  rmSync(work, { recursive: true, force: true });
}
