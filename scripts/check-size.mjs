// Fails when a built file exceeds its gzipped size budget (SDK-JS-5).
// Usage: node check-size.mjs <file> <max kB>
import { readFileSync } from "node:fs";
import { gzipSync } from "node:zlib";

const [file, maxKb] = process.argv.slice(2);
const bytes = gzipSync(readFileSync(file)).length;
const kb = (bytes / 1024).toFixed(2);
if (bytes > Number(maxKb) * 1024) {
  console.error(`${file}: ${kb} kB gzipped exceeds the ${maxKb} kB budget`);
  process.exit(1);
}
console.log(`${file}: ${kb} kB gzipped (budget ${maxKb} kB)`);
