// Lockfile comparison behind scripts/check-tauri-versions.mjs: does every
// Tauri crate sit on the same major.minor as its npm twin?
//
// This mirrors the rule `tauri build` enforces (tauri-cli `info/plugins.rs`,
// `check_mismatched_packages`): `tauri` is paired with `@tauri-apps/api`, each
// `tauri-plugin-<x>` with `@tauri-apps/plugin-<x>`; a pair is compared only
// when BOTH halves are installed, and only major.minor has to agree.
//
// The one addition: `tauri` and `@tauri-apps/api` must both be FOUND. If
// either lookup comes back empty the lockfile format moved under us, and
// passing vacuously is the failure this check exists to prevent.

/** Every locked version of every crate, from Cargo.lock's `[[package]]` blocks. */
export function cargoLockVersions(text) {
  const versions = new Map();
  for (const block of text.split(/^\[\[package\]\]\s*$/m).slice(1)) {
    const name = /^name = "([^"]+)"$/m.exec(block)?.[1];
    const version = /^version = "([^"]+)"$/m.exec(block)?.[1];
    if (!name || !version) continue;
    versions.set(name, [...(versions.get(name) ?? []), version]);
  }
  return versions;
}

/** The installed version of each top-level `@tauri-apps/*` package in package-lock.json. */
export function npmLockVersions(text) {
  const versions = new Map();
  const prefix = "node_modules/@tauri-apps/";
  for (const [path, entry] of Object.entries(JSON.parse(text).packages ?? {})) {
    if (!path.startsWith(prefix) || typeof entry?.version !== "string") continue;
    const rest = path.slice(prefix.length);
    // Top-level installs only: a nested copy is some dependency's own business.
    if (rest.includes("/")) continue;
    versions.set(`@tauri-apps/${rest}`, entry.version);
  }
  return versions;
}

const majorMinor = (version) => /^(\d+)\.(\d+)\./.exec(version)?.slice(1, 3).join(".");

/**
 * Compare the two lockfiles' text. `matched` has one line per pair that
 * agrees; `problems` is empty when nothing is wrong.
 */
export function checkTauriVersions(cargoLockText, packageLockText) {
  const crates = cargoLockVersions(cargoLockText);
  const npm = npmLockVersions(packageLockText);
  const matched = [];
  const problems = [];

  const pairs = [["tauri", "@tauri-apps/api"]];
  for (const npmName of [...npm.keys()].sort()) {
    const plugin = /^@tauri-apps\/plugin-(.+)$/.exec(npmName)?.[1];
    if (plugin) pairs.push([`tauri-plugin-${plugin}`, npmName]);
  }

  for (const [crateName, npmName] of pairs) {
    const crateVersions = crates.get(crateName);
    const npmVersion = npm.get(npmName);
    if (!crateVersions || !npmVersion) {
      // A plugin with one half installed is not a pair; the CLI skips it too.
      if (crateName !== "tauri") continue;
      if (!crateVersions) problems.push(`not found: crate \`tauri\` in Cargo.lock`);
      if (!npmVersion) problems.push(`not found: \`@tauri-apps/api\` in package-lock.json`);
      continue;
    }
    for (const crateVersion of crateVersions) {
      const line = `${crateName} (v${crateVersion}) : ${npmName} (v${npmVersion})`;
      const a = majorMinor(crateVersion);
      const b = majorMinor(npmVersion);
      if (!a || !b) problems.push(`unparseable version: ${line}`);
      else if (a !== b) problems.push(`mismatch: ${line}`);
      else matched.push(line);
    }
  }
  return { matched, problems };
}
