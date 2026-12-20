// Builds the WebAssembly module of the package: the binding crate in this
// directory compiled for wasm32-unknown-unknown, then wasm-bindgen's
// JavaScript glue (target `web`) written to `wasm/`.
//
// The release build uses the workspace's `wasm-release` profile (LTO,
// opt-level z, one codegen unit) and drops the module's name section;
// `--dev` builds the debug profile, quicker to compile, for the tests while
// working. `--wasm-opt` runs binaryen's
// wasm-opt -Oz on the module afterwards; the release workflow does not:
// it makes the module smaller but its gzipped form larger.
// wasm-bindgen-cli must be the version of the wasm-bindgen crate in
// Cargo.lock: the script checks it first.
//
// Usage, from typescript/leastward:
//   node scripts/build_wasm.mjs [--dev] [--wasm-opt]

import { execFileSync } from "node:child_process";
import { readFileSync, rmSync } from "node:fs";
import { fileURLToPath } from "node:url";

const packageDir = fileURLToPath(new URL("..", import.meta.url));
const rootDir = fileURLToPath(new URL("../../..", import.meta.url));
const isDev = process.argv.includes("--dev");
const runsWasmOpt = process.argv.includes("--wasm-opt");

function run(command, argList) {
  execFileSync(command, argList, { cwd: packageDir, stdio: "inherit" });
}

function getLockedVersion(crate) {
  const lock = readFileSync(`${rootDir}/Cargo.lock`, "utf8");
  const match = lock.match(new RegExp(`name = "${crate}"\\nversion = "([^"]+)"`));
  if (match === null) {
    throw new Error(`${crate} is not in Cargo.lock`);
  }
  return match[1];
}

const lockedVersion = getLockedVersion("wasm-bindgen");
let cliVersion;
try {
  cliVersion = execFileSync("wasm-bindgen", ["--version"], { encoding: "utf8" }).trim().split(" ")[1];
} catch {
  throw new Error(`wasm-bindgen not found: cargo install wasm-bindgen-cli --version ${lockedVersion} --locked`);
}
if (cliVersion !== lockedVersion) {
  throw new Error(`wasm-bindgen ${cliVersion} found, ${lockedVersion} needed (Cargo.lock): `
    + `cargo install wasm-bindgen-cli --version ${lockedVersion} --locked`);
}

const profile = isDev ? "dev" : "wasm-release";
run("cargo", ["build", "--locked", "-p", "leastward-wasm", "--target", "wasm32-unknown-unknown",
  "--profile", profile]);

const profileDir = isDev ? "debug" : "wasm-release";
const modulePath = `${rootDir}/target/wasm32-unknown-unknown/${profileDir}/leastward_wasm.wasm`;
rmSync(`${packageDir}/wasm`, { recursive: true, force: true });
// the name section (function names in stack traces) is half the release
// module: kept in dev builds only
const nameArgList = isDev ? [] : ["--remove-name-section"];
run("wasm-bindgen", ["--target", "web", "--out-dir", "wasm", ...nameArgList, modulePath]);

if (runsWasmOpt) {
  const output = `${packageDir}/wasm/leastward_wasm_bg.wasm`;
  run("wasm-opt", ["-Oz", "--enable-bulk-memory", "--enable-nontrapping-float-to-int", output,
    "-o", output]);
}
