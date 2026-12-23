import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const args = process.argv.slice(2);
const publish = args.length === 1 && args[0] === "--publish";
if (args.length && !publish) {
  throw new Error("Usage: pnpm release:alpha [--publish]");
}

function output(command, args) {
  return execFileSync(command, args, { cwd: root, encoding: "utf8" }).trim();
}

function run(command, args, cwd = root) {
  execFileSync(command, args, { cwd, stdio: "inherit" });
}

function integrity(tarball) {
  return `sha512-${createHash("sha512").update(readFileSync(tarball)).digest("base64")}`;
}

if (publish) {
  const branch = output("git", ["branch", "--show-current"]);
  const status = output("git", ["status", "--porcelain"]);
  const head = output("git", ["rev-parse", "HEAD"]);
  const remote = output("git", [
    "ls-remote",
    "--exit-code",
    "origin",
    "refs/heads/main",
  ]);
  if (branch !== "main" || status || remote.split(/\s+/)[0] !== head) {
    throw new Error("Publish from a clean main checkout at origin/main.");
  }
}

const packages = ["better-auth-fipa", "react-native-fipa"].map((name) => {
  const directory = join(root, "packages", name);
  const manifest = JSON.parse(
    readFileSync(join(directory, "package.json"), "utf8"),
  );
  return { directory, manifest };
});

const temporary = mkdtempSync(join(tmpdir(), "fipa-alpha-"));
try {
  run("pnpm", [
    "build",
    "--force",
    ...packages.map(({ manifest }) => `--filter=${manifest.name}`),
  ]);
  const archives = packages.map(({ directory, manifest }) => {
    const tarball = join(
      temporary,
      `${manifest.name.split("/").at(-1)}-${manifest.version}.tgz`,
    );
    run("pnpm", ["pack", "--silent", "--out", tarball], directory);
    return { directory, manifest, tarball, digest: integrity(tarball) };
  });

  for (const { directory, manifest, tarball } of archives) {
    run(process.execPath, ["scripts/package-smoke.mjs", tarball], directory);
    console.log(
      `Verified ${manifest.name}@${manifest.version} from its release tarball.`,
    );
  }
  for (const { tarball, digest } of archives) {
    if (integrity(tarball) !== digest)
      throw new Error(`Release tarball changed: ${tarball}`);
  }

  if (publish) {
    // Check both registry versions before uploading either. An interrupted
    // release can resume when the existing package is the same tested tarball.
    const pending = archives.filter(({ manifest, digest }) => {
      const { name, version } = manifest;
      const result = JSON.parse(
        output("npm", ["view", name, "versions", "--json"]),
      );
      const versions = Array.isArray(result) ? result : [result];
      if (!versions.includes(version)) return true;
      const published = JSON.parse(
        output("npm", [
          "view",
          `${name}@${version}`,
          "dist.integrity",
          "--json",
        ]),
      );
      if (published !== digest) {
        throw new Error(
          `${name}@${version} already exists with different contents. Bump the release version.`,
        );
      }
      console.log(`${name}@${version} already matches the verified tarball.`);
      return false;
    });
    for (const { tarball } of pending) {
      run("npm", ["publish", tarball, "--access", "public", "--tag", "alpha"]);
    }
  } else {
    console.log(
      "Both FiPA release tarballs passed. Publication was not requested.",
    );
  }
} finally {
  rmSync(temporary, { recursive: true, force: true });
}
