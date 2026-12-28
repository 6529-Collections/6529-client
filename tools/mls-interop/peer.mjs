// The web side of the MLS interop tests: the frontend's committed
// WebAssembly build (vendor/mls-wasm-web, byte for byte), driven over stdio
// with one JSON request per line. Test keys only; nothing leaves the process.
//
//   {"id":1,"op":"create"}                       -> device index
//   {"id":2,"op":"load","state":{"$b64":...}}     -> device index
//   {"id":3,"op":"call","d":0,"method":"createGroup","args":[g, meta]}
//   {"id":4,"op":"fn","name":"moduleInfo","args":[]}
//
// Byte arguments and results travel as {"$b64": "..."}.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
// MLS_WEB_BUILD: the build to host (default the web's shipped build).
const web = path.resolve(here, "../..", process.env.MLS_WEB_BUILD || "vendor/mls-wasm-web");
const manifest = readFileSync(path.join(web, "manifest.ts"), "utf8");
const file = /file:\s*"([^"]+)"/.exec(manifest)[1];
const sha256 = /sha256:\s*"([0-9a-f]{64})"/.exec(manifest)[1];
const bytes = readFileSync(path.join(web, path.basename(file)));
if (createHash("sha256").update(bytes).digest("hex") !== sha256) {
  throw new Error("the web MLS module does not match its manifest");
}
const glue = await import(pathToFileURL(path.join(web, "mls_wasm.js")).href);
glue.initSync({ module: bytes });

const devices = [];
const decode = (v) =>
  v && typeof v === "object" && "$b64" in v ? new Uint8Array(Buffer.from(v.$b64, "base64")) : v;
const encode = (v) => (v instanceof Uint8Array ? { $b64: Buffer.from(v).toString("base64") } : v);

function handle(req) {
  switch (req.op) {
    case "create":
      devices.push(glue.MlsDevice.create());
      return devices.length - 1;
    case "load":
      devices.push(glue.MlsDevice.load(decode(req.state)));
      return devices.length - 1;
    case "call": {
      const d = devices[req.d];
      return encode(d[req.method](...(req.args ?? []).map(decode)));
    }
    case "fn":
      return encode(glue[req.name](...(req.args ?? []).map(decode)));
    default:
      throw new Error(`unknown op ${req.op}`);
  }
}

const rl = createInterface({ input: process.stdin });
rl.on("line", (line) => {
  let req;
  try {
    req = JSON.parse(line);
    const result = handle(req);
    process.stdout.write(JSON.stringify({ id: req.id, ok: true, result: result ?? null }) + "\n");
  } catch (error) {
    process.stdout.write(JSON.stringify({ id: req?.id ?? null, ok: false, error: String(error) }) + "\n");
  }
});
process.stdout.write(JSON.stringify({ ready: true, info: JSON.parse(glue.moduleInfo()) }) + "\n");
