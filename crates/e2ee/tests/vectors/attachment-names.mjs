// Writes attachment-names.json: the web's own safeAttachmentName (frontend
// lib/e2ee/attachment-name.ts) run over tricky names. To regenerate, copy
// that file next to this one and run `node attachment-names.mjs` (Node 23.6
// or later strips the types). Non-ASCII is escaped in the output, so the
// file shows no invisible or bidirectional characters.
import { safeAttachmentName } from "./attachment-name.ts";
import { writeFileSync } from "node:fs";

const c = (...points) => String.fromCodePoint(...points);
const BS = c(0x5c); // a backslash
const inputs = [
  // The web's own test cases (attachment-name.test.ts).
  ["holiday.png", "fallback"],
  ["../../etc/passwd", "fallback"],
  [`evil${c(0x202e)}gnp.exe`, "fallback"],
  [`isolate${c(0x2066)}d${c(0x2069)}.txt`, "fallback"],
  [`arabic${c(0x61c)}mark.pdf`, "fallback"],
  [`zero${c(0x200b)}width${c(0xfeff)}.doc`, "fallback"],
  ["tab\there.txt", "fallback"],
  [`e${c(0x301)}te${c(0x301)}.txt`, "fallback"],
  [c(0x202e), "fallback"],
  ["a".repeat(251) + ".pdf", "file"],
  // Empty, edges and separators.
  ["", "file"],
  ["   ", "file"],
  ["...", "file"],
  [" .hidden. ", "file"],
  ["name.", "file"],
  ["/", "file"],
  [`${BS}${BS}server${BS}share`, "file"],
  [`a/${BS}b`, "file"],
  ["a   b", "file"],
  ["a__b", "file"],
  ["a _ b", "file"],
  ["photo .jpg", "file"],
  ["  spaced  name  .txt  ", "file"],
  // Whitespace JavaScript's \s knows, and what it does not.
  [`a${c(0xa0, 0x2003, 0x3000)}b`, "file"],
  [`line${c(0x2028)}sep${c(0x2029)}x`, "file"],
  ["vt\vff\fcr\rlf\n.txt", "file"],
  [`mongolian${c(0x180e)}vowel.txt`, "file"],
  // Controls and invisible marks.
  [`nel${c(0x85)}c1${c(0x9b)}del${c(0x7f)}.txt`, "file"],
  [`lrm${c(0x200e)}rlm${c(0x200f)}.txt`, "file"],
  [`lre${c(0x202a)}pdf${c(0x202c)}lro${c(0x202d)}.txt`, "file"],
  [`ok${c(0x200d)}zwj${c(0x200c)}znj.txt`, "file"],
  // NFC.
  [`${c(0x1100, 0x1161, 0x11a8)}.txt`, "file"],
  [`A${c(0x30a)}.png`, "file"],
  [`${c(0x212b)}.png`, "file"],
  [`${c(0xfb01)}le.txt`, "file"],
  [`r${c(0xe9)}sum${c(0xe9)}.pdf`, "file"],
  // Length, counted in code points, with the extension kept.
  [c(0x1f600).repeat(130) + ".png", "file"],
  ["a".repeat(200), "file"],
  ["a".repeat(130) + ".abcdefghijklmnop", "file"],
  ["a".repeat(130) + ".abcdefghijklmno", "file"],
  ["." + "a".repeat(200), "file"],
  ["a".repeat(118) + "_____" + ".txt", "file"],
];
const vectors = inputs.map(([raw, fallback]) => ({ raw, fallback, safe: safeAttachmentName(raw, fallback) }));
const json = JSON.stringify({
  source: `frontend lib/e2ee/attachment-name.ts (safeAttachmentName), run on Node ${process.version}`,
  vectors,
}, null, 2);
const ascii = json.replace(/[^\x20-\x7e\n]/g, (ch) => BS + "u" + ch.charCodeAt(0).toString(16).padStart(4, "0"));
writeFileSync(new URL("./attachment-names.json", import.meta.url), ascii + "\n");
console.log(`${vectors.length} vectors`);
