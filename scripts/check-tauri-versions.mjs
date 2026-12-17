#!/usr/bin/env node
// Fail when a Tauri crate and its npm twin sit on different major.minor.
// Usage: node scripts/check-tauri-versions.mjs [Cargo.lock] [package-lock.json]
//
// `tauri build` refuses to run on such a mismatch ("Found version mismatched
// Tauri packages"). PR CI never runs `tauri build` — only release.yml does —
// so without this step a lone npm or cargo bump is green on the PR and red at
// tag time. Dependabot proposed exactly that in December 2026: npm 2.13
// against crate 2.12, because the crate side (tauri, tauri-build, tauri-utils,
// tauri-runtime*) is tilde-pinned to each other and only moves as a set.
//
// The Dependabot ignore in .github/dependabot.yml stops the PR from being
// opened; this stops a mismatch from merging however it arrives. It reads the
// two lockfiles and nothing else: no network, no node_modules. The comparison
// and its tests live in scripts/lib/tauri-versions.mjs.

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { checkTauriVersions } from "./lib/tauri-versions.mjs";

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const cargoLockPath = process.argv[2] ?? join(repoRoot, "src-tauri", "Cargo.lock");
const packageLockPath = process.argv[3] ?? join(repoRoot, "package-lock.json");

const { matched, problems } = checkTauriVersions(
  readFileSync(cargoLockPath, "utf8"),
  readFileSync(packageLockPath, "utf8"),
);

for (const line of matched) console.log(`ok: ${line}`);

if (problems.length > 0) {
  for (const line of problems) console.error(`FAIL: ${line}`);
  console.error(
    "\ncheck-tauri-versions: `tauri build` (release.yml) refuses a Tauri crate and npm\n" +
      "package on different major.minor releases. Move both halves in one PR — see the\n" +
      "note on the @tauri-apps ignores in .github/dependabot.yml.",
  );
  process.exit(1);
}

console.log("\ncheck-tauri-versions: every Tauri crate matches its npm package on major.minor.");
