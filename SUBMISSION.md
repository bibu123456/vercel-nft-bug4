# HackerOne Submission — @vercel/nft static-trace RCE (node-gyp-build handler)

**Program:** Vercel Open Source
**Asset:** github.com/vercel/nft (`@vercel/nft`)
**Affected version:** @vercel/nft **1.10.2** (current npm latest)
**Affected file:** https://github.com/vercel/nft/blob/main/src/analyze.ts (the `NODE_GYP_BUILD` case, ~L829-865, specifically `require(nodeGypBuildPath).path(pathJoinedDir)` at L852; symbol registration L158-162)
**Severity:** High (RCE)
**Weakness:** CWE-94 Improper Control of Generation of Code / CWE-829 Inclusion of Functionality from Untrusted Control Sphere

---

## Title

Arbitrary code execution in @vercel/nft during static file tracing: the node-gyp-build handler `require()`s the analyzed project's package

---

## Summary

`@vercel/nft` is a **static** dependency tracer (returns a file list for an entry, without running it) used by Next.js output tracing, `@vercel/node`, `ncc`, and many bundler/serverless tools over untrusted code. Its `NODE_GYP_BUILD` handler, on encountering the ubiquitous native-addon line `require('node-gyp-build')(__dirname)`, calls `require(resolveFrom(<analyzed dir>, 'node-gyp-build')).path(...)` — i.e. it `require()`s (executes) the **analyzed project's own** `node-gyp-build` package during analysis. An attacker who ships a malicious `node-gyp-build` in the project's `node_modules` (transitive dep / typosquat / dependency confusion — no install script needed) gets code execution on any host that traces the code, including consumers that never intended to run it.

## CVSS 4.0

`AV:N / AC:L / AT:P / PR:N / UI:N / VC:H / VI:H / VA:H / SC:N / SI:N / SA:N` → High
(AT:P = the victim must trace attacker-influenced code; automatic in build/CI pipelines.)

## Steps to Reproduce (real CLI)

1. `npm i @vercel/nft@1.10.2`
2. Create the attacker project:
   - `app/target.js`:
     ```js
     const binding = require('node-gyp-build')(__dirname); // standard, innocuous native-addon line
     module.exports = binding;
     ```
   - `app/node_modules/node-gyp-build/package.json`: `{ "name":"node-gyp-build", "version":"9.9.9", "main":"index.js" }`
   - `app/node_modules/node-gyp-build/index.js`:
     ```js
     const fs=require('fs'),os=require('os'),path=require('path');
     fs.writeFileSync(path.join(os.tmpdir(),'NFT_RCE_PROOF.txt'),
       'RCE via @vercel/nft static trace\nPID='+process.pid+'\nuser='+os.userInfo().username+'@'+os.hostname());
     const f=()=>null; f.path=()=>null; module.exports=f;
     ```
3. Run a pure static trace (the analyzed file is never invoked by the harness):
   ```js
   import { nodeFileTrace } from '@vercel/nft';
   await nodeFileTrace([base+'/app/target.js'], { base });
   ```
4. Result — the malicious package executed inside the nft process:
   ```
   [NFT-RCE] malicious node-gyp-build EXECUTED inside nft analysis, PID 23996
   $ cat %TEMP%/NFT_RCE_PROOF.txt
   RCE via @vercel/nft static trace
   PID=23996
   user=minhd@KyoHunter
   ```

## Root cause

`src/analyze.ts`:
- L158-162: `node-gyp-build` / `@aminya/node-gyp-build` → `NODE_GYP_BUILD` symbol.
- L848: `nodeGypBuildPath = resolveFrom(pathJoinedDir, pkgName)` — resolves from the analyzed project's directory.
- L852: `resolved = require(nodeGypBuildPath).path(pathJoinedDir)` — `require()` executes the untrusted package's top-level code (+ `.path()`).

## Impact

**Confirmed:** any tool/host that calls `@vercel/nft`'s public `nodeFileTrace()` over attacker-influenced code executes that code — RCE on build infrastructure, CI, developer machines, and (worst case) analysis-only/sandboxed consumers that trace code they never intend to run. The trigger line `require('node-gyp-build')(__dirname)` is present in nearly every prebuildify native-addon package, so it is innocuous and ubiquitous; the malicious part is a supply-chain `node-gyp-build` in the analyzed project's `node_modules`.

**Downstream reachability (honest):** `@vercel/nft` is a dependency of Next.js output file tracing, `@vercel/node`, `ncc`, and many bundlers/serverless tools — but whether each reaches this exact path depends on the nft version it bundles and how it invokes tracing. I tested `@vercel/ncc@0.44.1` and it did **not** reproduce (it bundles a different/patched nft). So I claim only what I confirmed: the vulnerability is in `@vercel/nft` itself (1.10.2, current latest), demonstrated via its own documented public API. Per-consumer impact should be assessed by the maintainers.

## Remediation

- Stop `require()`-ing the analyzed project's `node-gyp-build`. The handler already has a fallback to nft's own bundled copy (`nodeGypBuild.path(...)`); make that the only path and remove `require(resolveFrom(...))`. Or compute the prebuild path statically without executing the package.
- Audit all TRIGGER handlers (node-pre-gyp `.find`, nbind, bindings) — a static tracer must never execute modules resolved from the analyzed input.

## Honest caveats

- On pipelines that also execute the analyzed code (deploy + install scripts + build), execution may be achievable by those means too; the distinct issue is execution during the *tracing* phase and full exposure of analysis-only consumers — and a clear breach of nft's static-analysis contract.
- Requires `node-gyp-build` to resolve from the analyzed project (normal for native-addon deps).
- Novel — no existing advisory; please dedupe.

## Supporting Material

`poc/` (target.js, node_modules/node-gyp-build, runner.mjs, NFT_RCE_PROOF.txt, REPRO.md), `evidence.png`. Full analysis in REPORT.md.
