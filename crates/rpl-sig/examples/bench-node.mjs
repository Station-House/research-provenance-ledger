// Runs the wasm32-wasip1 build of the benchmark under Node's WASI, i.e. on V8 (the engine
// Cloudflare Workers use):
//
//   cargo build --release -p rpl-sig --example bench --target wasm32-wasip1
//   node crates/rpl-sig/examples/bench-node.mjs target/wasm32-wasip1/release/examples/bench.wasm [N]
import { readFile } from "node:fs/promises";
import { WASI } from "node:wasi";

const [path, n = "25"] = process.argv.slice(2);
const wasi = new WASI({ version: "preview1", args: ["bench", n] });
const module = await WebAssembly.compile(await readFile(path));
wasi.start(await WebAssembly.instantiate(module, wasi.getImportObject()));
