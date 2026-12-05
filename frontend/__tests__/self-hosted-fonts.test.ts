/**
 * The typeface ships in the repo, not from Google (TheHub #62777).
 *
 * publish-frontend/319 failed because `next build` fetched IBM Plex from
 * fonts.googleapis.com at build time and the fetch failed. Promote needs
 * publish, so one network blip blocked a MyKronos deploy, and the build took an
 * unpinned third-party input. The faces are now vendored under `app/fonts/` and
 * loaded with `next/font/local`; these tests hold that in place.
 *
 * They read files rather than run a build: the build itself (no network) is the
 * other half of the evidence, recorded on the PR.
 */
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const FONTS = `${ROOT}app/fonts/`;
const SELF = "__tests__/self-hosted-fonts.test.ts";

/** Source that ships or builds: not dependencies, build output or this file. */
function sourceFiles(dir = ROOT, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    if (["node_modules", ".next", "test-results", "playwright-report"].includes(name)) continue;
    const path = `${dir}${name}`;
    if (statSync(path).isDirectory()) {
      sourceFiles(`${path}/`, out);
    } else if (/\.(tsx?|mts|mjs|cjs|jsx?|css)$/.test(name) && !path.endsWith(SELF)) {
      out.push(path);
    }
  }
  return out;
}

// The weights the app uses (400, 500, 600), latin subset, from the official
// IBM Plex release (@ibm/plex-sans 2.0.0 = Plex Sans 3.006, @ibm/plex-mono 2.5.0).
// The same values are in app/fonts/README.md.
const SHA256: Record<string, string> = {
  "IBMPlexSans-Regular-Latin1.woff2": "bdb53f2af84b15e0a742428f5e199dacc3e6fd60776f0aebd9f700e2c97c960f",
  "IBMPlexSans-Medium-Latin1.woff2": "668a0d9eabbfac0925f431988f56222b8b989ad66a0a78e91bc5889f73fe274a",
  "IBMPlexSans-SemiBold-Latin1.woff2": "8251b7fc61b580c2f52550fa69b3c49fb94fc333815ad301ca6b1f6d15420f85",
  "IBMPlexMono-Regular-Latin1.woff2": "e8993d946649b9d01abb1ed06d574b19d8ea3e66b5c3948602db335c44c18e56",
  "IBMPlexMono-Medium-Latin1.woff2": "41201b658a328b9d00368215c2f1102770f80b15952ab82631e4006255e6365d",
  "IBMPlexMono-SemiBold-Latin1.woff2": "b7acd05041ab65f3b7039e218ddd893065e11a07e85ea85019473152a51b6b7d",
  "OFL-1.1-LICENSE.txt": "37784b44044a4ffd9256702b7c0982c37e5c8887ba90c6dca0479aea93dc898d",
};

describe("no build-time font fetch", () => {
  it("no source file imports next/font/google", () => {
    const specifier = ["next", "font", "google"].join("/");
    const importing = sourceFiles().filter((file) => {
      const text = readFileSync(file, "utf8");
      return new RegExp(`(from|import|require)\\s*\\(?\\s*["']${specifier}["']`).test(text);
    });
    expect(importing.map((f) => f.slice(ROOT.length))).toEqual([]);
  });

  it("no source file names a Google Fonts host", () => {
    const naming = sourceFiles().filter((file) =>
      /fonts\.(googleapis|gstatic)\.com/.test(readFileSync(file, "utf8")),
    );
    expect(naming.map((f) => f.slice(ROOT.length))).toEqual([]);
  });

  it("the CSP needs no font host beyond 'self'", () => {
    const proxy = readFileSync(`${ROOT}proxy.ts`, "utf8");
    const fontSrc = /font-src ([^;]*);/.exec(proxy)?.[1];
    expect(fontSrc).toBe("'self' data:");
  });
});

describe("the vendored faces", () => {
  it("layout.tsx loads them with next/font/local and keeps the variable names", () => {
    const layout = readFileSync(`${ROOT}app/layout.tsx`, "utf8");
    expect(layout).toMatch(/from "next\/font\/local"/);
    expect(layout).toContain('variable: "--font-plex-sans"');
    expect(layout).toContain('variable: "--font-plex-mono"');
    // Each of the three weights, for each of the two families.
    for (const file of Object.keys(SHA256).filter((f) => f.endsWith(".woff2"))) {
      expect(layout).toContain(`./fonts/${file}`);
    }
  });

  it("every vendored file is present and is the file that was pinned", () => {
    for (const [file, sha] of Object.entries(SHA256)) {
      expect(existsSync(`${FONTS}${file}`), file).toBe(true);
      // The licence is text and a checkout may give it back with either line
      // ending (IBM ships CRLF, the repo stores LF), so it is hashed as LF.
      const bytes = readFileSync(`${FONTS}${file}`);
      const hashed = file.endsWith(".txt")
        ? Buffer.from(bytes.toString("utf8").replace(/\r\n/g, "\n"))
        : bytes;
      expect(createHash("sha256").update(hashed).digest("hex"), file).toBe(sha);
    }
  });

  it("carries nothing but what it pins, and names the licence", () => {
    const present = readdirSync(FONTS).filter((f) => f !== "README.md" && !f.startsWith("."));
    expect(present.sort()).toEqual(Object.keys(SHA256).sort());
    expect(readFileSync(`${FONTS}OFL-1.1-LICENSE.txt`, "utf8")).toContain("SIL Open Font License, Version 1.1");
  });
});
