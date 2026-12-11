# Progress log

Last updated: 2026-12-08, session 8. Resume here.

## Where we are

Runs end to end as a GitHub Action: live on this repository, rehearsed on a throwaway fork. 12 rules, 928 default tests plus 31 `perf`-marked tests (`pytest -m perf`, about 2.5 minutes). Everything is Python standard library only.

| Area | State |
|---|---|
| Docs, threat model, ADRs 0001-0005 | Done and current. ADR-0002 (Python) is still **provisional**. |
| Engine, policy, diff parser, classifier | Done. Fail-safe: errors and partial scans never pass. Caps: 1000 files, 16 MiB added (5 MiB until 2026-12-07), 1,000,000 chars per line, 60 s. A scan that hits a cap says which one. |
| Rules (12) | `EXEC-OBFUSCATED` (new, see `docs/recall-real-attacks.md`), `HOOK-NPM`, `HOOK-PYSETUP`, `HOOK-PYBACKEND`, `EXEC-DROPPER`, `CI-PRT`, `CI-UNPINNED`, `CI-PERMS`, `CI-SECRETS`, `CI-PIPE-SH`, `CI-INJECT`, `SCANNER-TAMPER`. See `docs/rules.md`. |
| In-repo corpus | 30 malicious, 30 benign. Written with the rules, so 100% recall is a sanity check, not evidence. Two cases are real diffs. |
| Real-attack corpus | `corpus_real/`: 8 defanged cases from documented incidents (xz, event-stream, tj-actions, nx, Shai-Hulud). First run caught **4 of 8**; `EXEC-OBFUSCATED` then caught 2 of the 4 misses, but it was written looking at them, so that is not independent evidence. The other 2 (binary test files, an added dependency) are outside what a diff-text scanner sees. See `docs/recall-real-attacks.md`. |
| Fetcher | Done, GET-only. Exercised on four real samples (800, 684, 543 and 300 PRs). |
| Reporter, `report_io`, `publisher`, `cli` | Done. Escaping verified against GitHub's real renderer. Trust model in ADR-0005. |
| Action workflow | `.github/workflows/pr-scan.yml`: `pull_request_target`, two jobs, scanner pinned by SHA (currently `61473a8`, main after #36: `BINARY-IN-TESTS` and the `curl`/`wget`-as-a-name fix; before that `6f2f326`, main after #32: 16 MiB cap, faster `EXEC-DROPPER` patterns, `.map` lines; before that `0f862c9` included the CI-UNPINNED tag-bump downgrade (#30), the SCANNER-TAMPER vendored-CODEOWNERS fix and `EXEC-OBFUSCATED` and the `EXEC-DROPPER`, `CI-SECRETS` and `CI-INJECT` false-positive fixes). 18 property tests guard it. |
| Protection of this repo | Branch protection and CODEOWNERS applied (`docs/branch-protection.md`). Since 2026-11-09: 0 approvals, `PR scanner` required, **enforced on admins**, so no merge skips the scan. |
| Real-world runner | `python -m pr_scanner.realworld`, plus data in `realworld/`. |
| CI | `.github/workflows/tests.yml` runs the default suite on every PR and push to `main`, `pytest -m perf` weekly and on demand. Packages pinned by hash. 12 property tests guard it. **Not yet a required check.** |
| Merged 2026-11-10 to 11-11 | #19 scanner pin bump to `774145e`, #20 license copyright line, #21 docs refresh, #9 real-attack recall corpus, #10 `EXEC-OBFUSCATED`, #11 fresh real-world sample, #12 and #14 `EXEC-DROPPER` false-positive fixes, #13 scanner pin bump, #15 `CI-SECRETS` fix, #16 `CI-INJECT` fix, #17 Apache-2.0 license, #18 README refresh. |
| Merged 2026-11-09 | #4 (CI), #5 (`EXEC-DROPPER` bundle fix), #6 (real-world runner, plus two resume and summary fixes found in review), #7 (this data and docs). #3 was closed and split into #5-#7 for review (16k lines, 92% JSON). |

## Verified on real systems (2026-11-09)
- **Fetcher and engine** on 800 recent merged PRs from 32 public repos (14,421 files, 0 fetch errors).
- **Reporter** against GitHub's Markdown renderer (mentions, links, issue and commit references, HTML and hidden characters all inert after one fix) and a real check run with 27 annotations.
- **Action** in GitHub Actions on a fork (benign PASS, malicious BLOCK, workflow-tamper BLOCK after `SCANNER-TAMPER`) and on this repo (PR #1 and #2 passed the scan and were held by the code-owner gate).
- **Pinned scanner:** the live scan installs the pinned SHA (first read in the Actions log on 2026-11-11 as `pr-scanner@6adbd9c...`; the pin has since moved to `774145e` in #19, then to `cd0ec39`, then to `0f862c9`, then to `6f2f326`, then to `61473a8`).
- **Trust claim:** a PR that rewrites the scan step cannot disable the scan; the base-branch workflow ran and the forged step never did.

## Real-world measurement (800 PRs, scanner at `3a676cf`; historical, the false positives named here are since fixed)
Data and hand labels: `realworld/`. All PRs are benign, so this measures false positives and noise only.

| Outcome | PRs | Rate | 95% CI |
|---|---|---|---|
| Pass | 757 | 94.6% | 92.8 to 96.0% |
| Warn | 16 | 2.0% | 1.2 to 3.2% |
| Block | 15 | 1.9% | 1.1 to 3.1% |
| Incomplete | 12 | 1.5% | 0.9 to 2.6% |

Of the 15 blocks, **14 were false positives** (about 1.75%, CI 1.0 to 2.9%): 12 were `EXEC-DROPPER` on compiled JS-action bundles, 1 was `CI-INJECT` on a `concurrency.group` key, 1 was `CI-SECRETS` on `GITHUB_TOKEN` sent to `api.github.com`. One was rule-correct (`@master` action). The NFR-03 gate (blocked-benign at most 2%) is **not demonstrated**, and the sample over-represents Actions repos (12 of the 14 come from 5 repos that commit bundles). Warn noise is mostly `id-token: write` (9 of 16) and routine CODEOWNERS edits (4).

After the bundle fix (`0e55018`, local), a re-scan of the 27 flagged PRs: the 12 bundle blocks no longer block (`EXEC-DROPPER` is LOW) but become INCOMPLETE because those bundles add 5 to 11 MiB, over the engine's 5 MiB cap. **Do not quote the 1.9% as current**, and do not reuse this sample as independent evidence for `EXEC-DROPPER`.

## Fresh real-world sample (684 PRs from 35 new repos, 2026-11-10, scanner at `e95f51e`)
Data and hand labels: `realworld/*-2026-11-10.json`. None of these repos were in the first sample, and no rule was tuned on them. All PRs are presumed benign, so this measures false positives and noise only, **not recall**. Evidence snippets are not stored. Chosen to cover what the first sample lacked: `setup.py`/packaging, autotools and C (xz, libuv), shell (nvm, pyenv, ohmyzsh, Homebrew), install-script and bundle-heavy JS.

| Outcome | PRs | Rate | 95% CI |
|---|---|---|---|
| Pass | 646 | 94.4% | 92.5 to 95.9% |
| Warn | 16 | 2.3% | 1.4 to 3.8% |
| Block | 3 | 0.4% | 0.2 to 1.3% |
| Incomplete | 19 | 2.8% | 1.8 to 4.3% |

Of the 3 blocks, **2 are false positives** (0.29%, CI 0.08 to 1.1%), both `EXEC-DROPPER` High, in two different repos: a build script that downloads *source* tarballs, runs `configure`/`make` and `chmod +x`'s the libraries it built (psycopg2), and a test that spawns `pnpm next dev` and `fetch()`es the local server (tailwindcss). The third (`actions/download-artifact@main` in upload-artifact's own tests) is rule-correct. **NFR-03 (blocked-benign at most 2%) holds on this sample**, with the first sample's caveat: it is presumed-benign merged PRs from well-known projects, and the upper CI bound (1.1%) is still below 2%, but the sample is not a random draw of all PRs.

- **Warns (16):** 10 are `CI-UNPINNED` Medium on tag-pinned `pypa/cibuildwheel` or `docker/setup-qemu-action` in version-bump PRs (new noise class, 2 repos), 5 are `id-token: write` or a CODEOWNERS edit (already in the backlog), 1 is a `pull_request_target` gated on a label (worth a look).
- **Incomplete (19):** 14 compiled bundles (3.9 to 8.8 MB, `dist/index.cjs`, all from `docker/*` and `actions/*` repos), 1 PR with 1,855 files (over the 1000-file cap), 4 old PRs whose head repository is gone (sampling artifact). The runner does not record *why* a scan was incomplete; checked on one 3.9 MB bundle: incomplete with and without `EXEC-OBFUSCATED`.
- **`EXEC-OBFUSCATED`:** 10 hits, all LOW on `docker/*` `dist/index.cjs` bundles, so **no change to any outcome and 0 hits on any non-bundle file**. It adds about 50% to scan time on bundles (4.6 s to 7.1 s on a 3.9 MB one), far inside the 60 s budget.
- **Transport:** 6 PRs first failed with `URLError` (a flaky connection mid-run) and were re-run once; they are counted with their re-run result.
- **Validation of the package-manager-spawn fix (`d5337cd`), 543 PRs from 28 further new repos:** 537 pass, 6 warn (4 tag-pinned actions, 2 `contents: write` in release jobs), 0 block, 0 incomplete, 0 error (95% upper bound for blocks about 0.7%). No `EXEC-DROPPER` finding at all, so this shows no new false positives but **cannot show the exemption mattered**; a before/after scan with `main`'s code would. Data: `realworld/*-2026-11-10-validation.json`.
- **Build-script sample (300 PRs, 12 repos chosen for shell build scripts, scanner at `861abb1`):** 295 pass, 4 warn, 1 block, 0 incomplete, 0 error. The block is `direnv/direnv#1627`, an installer that downloads a prebuilt binary and `chmod a+x`'s it (rule-correct; the documented legitimate-installer limit; the new source-build cap correctly does not apply). **The cap itself fired on no PR**, so this sample does not exercise fix (b); the evidence for it is psycopg2#1755 (block to warn) and the unit tests. New false-positive class: `SCANNER-TAMPER` on a *vendored* CODEOWNERS (`vendor/.../CODEOWNERS`). Data: `realworld/*-2026-11-10-build-scripts.json`.
- **Counting note (NFR-03):** the gate says "blocked-benign", which literally includes every block of a benign PR, rule-correct ones too. Earlier figures here counted only blocks labelled false-positive. Strict counts: fresh sample 3 of 684 (0.44%, CI 0.15 to 1.3%); build-script sample 1 of 300 (0.33%). Both are under 2%.
- **Fresh sample after the cap and regex change (2026-12-08, scanner `6f2f326`):** 612 PRs from 34 repos not used before: 603 pass, 8 warn, 0 block, 1 incomplete, 0 error. Strict blocked-benign 0 of 612 (95% upper bound about 0.6%); incomplete 0.2%, down from about 3%, and the one left is a 1,159-file PR. The 8 warns are rule-correct or known noise: tag-pinned actions (`CI-UNPINNED`, 3 MEDIUM), `id-token: write` and `contents: write` (`CI-PERMS`), CODEOWNERS edits (`SCANNER-TAMPER`, 3), `secrets: inherit` (`CI-SECRETS`), and a bun test that spawns the `bun` binary (`EXEC-DROPPER` MEDIUM, 2 files in one PR). Caveats: presumed-benign merged PRs from well-known projects; one reviewer, who also wrote the rules. Data: `realworld/*-2026-12-08.json`.
- **Limits of this evidence:** 10 of the 14 bundle PRs come from 3 related repos, so bundle numbers are not independent draws; 1 reviewer labelled everything and also wrote the rules.

## Backlog
Priority: **P1** do next, **P2** soon, **P3** later or if wanted.

### A. Detection quality (found by the real-world run)
- **Done (#16): `CI-INJECT` on `concurrency.group`.** Narrower than the backlog idea ("only flag `run:` and `script:`"): an allowlist of non-script keys (`concurrency.group`, inline `concurrency:`, top-level `run-name:`), honoured only when the fetched head file proves where the line sits (so a fake `concurrency:` typed into a `run:` block, `group:` under `with:`, a continuation line, or a misaligned file all stay HIGH; no file context means no exemption). Other keys such as `name:` were left alone on purpose: a matrix value can reach a script later. Evidence: numpy#33227 blocks before and passes after through the real fetcher, plus 14 unit tests; no new sample run.
- **Done (#15, owner decision 2026-11-10): `CI-SECRETS` `GITHUB_TOKEN` to `api.github.com`.** That one case is now MEDIUM (a warn). A secret to any other host, including a third-party API (PagerDuty), stays HIGH. Narrow by design: one line, only `GITHUB_TOKEN`, every URL exactly `https://api.github.com`, no re-routing flags. actions/cache#1699: 5 HIGH findings before, 2 after (the PagerDuty lines), so that PR still blocks, on purpose. Evidence is that PR and 17 unit tests (3 downgrades, 12 evasions that stay HIGH), not a sample.
- **P2 `SCANNER-TAMPER` on CODEOWNERS.** Warn only on removals and on additions that can take over (a catch-all line, `.github/`, scanner paths); last matching pattern wins, so those are the dangerous ones.
- **P2 `CI-PERMS` on `id-token: write`.** The recommended OIDC publishing setup; LOW when it is the only signal.
- **P3 `CI-UNPINNED`.** `slsa-github-generator` must be referenced by tag; consider a documented exception. Tag pins of first-party actions are already LOW.
- **P1 `EXEC-DROPPER` false positives found in the fresh sample (2 of 3 blocks).** (a) **Done 2026-11-10:** a test that spawns a dev server (`spawn('pnpm next dev')`) and `fetch()`es it no longer counts the spawn (narrow package-manager exemption, see `docs/rules.md`); the tailwindcss PR now passes. A "localhost URL" rule was considered and dropped: the URL there is read from the server's stdout, so it never appears as a literal. (b) **Done 2026-11-10 (scoped first):** a build script that downloads source, runs configure/make and `chmod +x`'s built libraries (psycopg2#1755) now warns (MEDIUM) instead of blocking. A pattern exemption was rejected because `chmod +x` is the only execute signal in shell, so any exempted pattern could be copied by an attacker; this is a severity cap that keeps the finding visible. Known cost: adding a `make` line downgrades a block to a warn. A reviewed suppression mechanism (FR-11) remains the better long-term release valve for false positives of this kind.
- **Done (2026-12-08): `BINARY-IN-TESTS`** (the xz gap). MEDIUM when a non-media binary is added or modified in a test or fixture path and no source file changes; LOW for added or modified executables and archives elsewhere; images, fonts, audio, video and PDF ignored; max 5 findings per PR. Measured first on 2,937 real merged PRs (`realworld/binary-signal-2026-12-08.json`, a files-API heuristic that over-counts: empty files and 3,000-file PRs look binary): any binary 0.89%, non-media 0.72%, MEDIUM shape **0**, LOW shape about 0.4%. Evidence is that measurement, 20 unit tests and 2 corpus cases, **not** a scanner run over the samples; recall on the real xz case now 5/8 in `corpus_real` but that case was used to design the rule, so it is not untuned evidence. Limit: an attacker can add one source change to avoid MEDIUM.
- **P2 Gap: a new dependency is invisible** (event-stream: one line adding an unknown package). Needs data outside the diff (registry age, maintainers); relates to FR-07 and FR-18. Found by `corpus_real`.
- **Done (#26, merged 2026-11-12): `SCANNER-TAMPER` on a vendored CODEOWNERS** (`vendor/.../CODEOWNERS`, found in buildkit). Only the root, `.github/` and `docs/` locations are looked at. A rename that moves CODEOWNERS out of those three places is HIGH (it stops being read, like a deletion). 7 new tests; no sample run.
- **P3 Legitimate binary installers** (`install.sh` that downloads a prebuilt binary and `chmod +x`'s it, found in direnv) still block `EXEC-DROPPER`. This is the documented limit; a pattern exemption would be copyable by an attacker, so the answer is a reviewed suppression (FR-11), not a looser rule.
- **Done (2026-11-13): `CI-UNPINNED` on tag bumps.** A new tag of an action the same file already referenced by tag is LOW (no new trust); everything else is unchanged (SHA-to-tag downgrade, branches, new actions, Docker tags stay as before). Evidence: 58 real PRs that had any `CI-UNPINNED` finding in the four samples, scanned with `main` and with the change: 14 warns become passes, 0 outcomes get worse, MEDIUM findings 65 to 9, HIGH unchanged at 9, only `CI-UNPINNED` findings differ. Caveat: those PRs were picked *because* they had the finding, so this shows the noise drop, not independent recall; 18 unit tests pin the narrow edges.
- **Done (2026-12-08): `EXEC-DROPPER` no longer counts `curl`/`wget` used as a name.** Outside shell scripts, a bare one that is an assignment target, an attribute or subscript base, follows `.`, or follows `def`/`function`/`let`/`const`/`var`/`class` is not a download signal. Next to a quote, a slash, `-` or `$` it is still a command; calls, bare arguments, `==` and all shell scripts still count. Evidence: 16 unit cases in `tests/fixtures/dropper_identifier_cases.json` (13 names that stop counting, 14 real commands that still do); before/after on all 28 sampled PRs that had any `EXEC-DROPPER` finding: 0 differences, so it fixes our own tests and changes no real outcome.
- **P2 `EXEC-DROPPER` limits.** More than 100k code chars of real-looking code between two signals in one new file reduces to LOW (pinned by a test). No cross-file correlation. No "dist changed but source did not" signal. Legitimate binary installers (esbuild, puppeteer, sharp style) are untested: the sample's recent PRs never touched install scripts.
- **P3 Other rule gaps** (`docs/rules.md`): YAML folded scalars, removed `permissions:` blocks, `format()` taint, dynamic lookups, hand-written reports through unusual tools.

### B. Engine and fetcher limits
- **Done (2026-12-07): the 5 MiB added-bytes cap is now 16 MiB.** Profiling showed the time was in the `EXEC-DROPPER` spawn and CI regexes (each branch began with its own `\b`, so the engine retried all of them at every character), not in the Python loop, so a keyword pre-filter was not the fix. One shared `\b(?:...)` matches exactly the same text (a property test compares it with the old patterns, kept in `tests/fixtures/dropper_regex_v1.txt`) and is about 5x faster. `EXEC-DROPPER` went from about 2.9 to 1.3 s per MB. A synthetic 16 MiB bundle scans in about 30 s of the 60 s budget, ordinary and dense-signal alike (`tests/test_engine_perf.py`, ceiling 45 s). Re-scan of the 27 size-incomplete PRs from the samples: 7 passed (all `actions/*`, LOW findings only) and 20 were still INCOMPLETE, 19 of them for a different reason: a single line over 1,000,000 characters in a `dist/index.cjs.map` source map (now named in the report; it was invisible before). A source map is never read as code by any rule, so its over-long line no longer marks a scan incomplete (it is still truncated; `.map` extension only, case-insensitive, pinned by tests). With both changes **26 of the 27 pass** (LOW `EXEC-DROPPER` and `EXEC-OBFUSCATED` only, 0 warns, 0 blocks); the 27th is webpack#23217 with 4,619 files, over the 1000-file cap. Caveat: these PRs come from 4 related repos (`actions/*`, `docker/*`) and were picked because they were incomplete. Scans now say which limit they hit (`ScanResult.limit_reasons`, stored in the runner's `notes`).
- **P2 Workflow-context read limit of 50** leaves codeql-action-style PRs INCOMPLETE (6 of 800). Raise, or read only what the rules need.
- **P2 File-count check is two-sided.** Renames appear as delete plus add, so the diff has more files than `changed_files` (Django #22222). Extra files in the diff are not truncation: make the check one-sided.
- **P3 Deleted fork heads** make old merged PRs INCOMPLETE. A sampling artifact; live PRs are unaffected.
- **P2 Time budget is not preemptive** (checked between rules). Planned: per-rule timeout in a worker (T-S03).
- **P3** Huge-PR fallback and the 406/413/422 refusal codes are not confirmed on the real API (the 800-PR run included PRs with thousands of files, but which path they took was not recorded). No ETag or caching. A rate limit aborts instead of waiting. The PR base can move after metadata is read (the diff stays self-consistent).

### C. Action, reporting and operations
- **Done 2026-11-09: GitHub's default `pull_request_target` block.** GitHub will block `pull_request_target` in public repositories by default from **2026-12-02** (a brownout on 2026-11-09 gave `startup_failure` on PRs #3 and #4; failed-at-startup runs cannot be re-run, only a new push or reopen starts one). A repository Actions policy (id 12534, Settings > Actions > Policies) now allows only `pull_request_target`, only for `.github/workflows/pr-scan.yml`. **Not yet confirmed** that the path format matches and that it suppresses the default block: check the first PR scan after 2026-12-02. Adopter docs must tell every adopter to create the same policy.
- **P2 Our own scan flags our own tests.** Attack-like literals in Python test files are, to the scanner, attack-like code; PR #3 was blocked on its first scan. Fixed for the new code by `tests/fixtures/snippets.txt` (data files are not read by `EXEC-DROPPER`); `tests/test_snippets.py` keeps listed files clean when scanned whole. Still inline, so edits near those lines will be flagged: `test_cli.py`, `test_rules_hooks.py`, the older half of `test_rules_dropper.py`, and `src/pr_scanner/rules/dropper.py` (its own regexes). Tests are never exempt from scanning: CI runs them.
- **Done 2026-11-13: `tests` is a required status check**, pinned to the GitHub Actions app (id 15368) like `PR scanner` (`docs/branch-protection.md`). Keep `tests.yml` free of path filters, or a skipped required check blocks merging.
- **Keep PRs reviewable.** Merge with a plain `gh pr merge N --squash` once the scan passes (`--admin` is blocked, see branch protection). Split by concern, keep generated data separate and mark it `linguist-generated` (`.gitattributes`), and open each PR with a "where to look" guide.
- **Done (2026-11-13): merged branches deleted**, local and remote. Kept on purpose: `test/benign-workflow` and `test/defanged-attack` (live smoke-test PRs #22 and #23, closed; reopen to re-scan after a pin bump) and `corpus/realworld-runner` (closed #3, backup).
- **P2 Fresh real-world sample** after the next rule fixes (the current one is no longer independent for tuned rules).
- **P2 Visual check of the Checks tab.** **WARN done 2026-12-09:** the owner saw the warning from the throwaway PR #38 (closed) on GitHub. Still unchecked by eye: the `<!-- x -->` annotation path, and `action_required` (INCOMPLETE).
- **P2 Confirm the conclusion mapping:** WARN is `neutral` (passes required checks), INCOMPLETE is `action_required`, BLOCK and ERROR are `failure`. **WARN confirmed 2026-12-09** through the API on PR #38 (`BINARY-IN-TESTS` MEDIUM, new pin `61473a8`: conclusion `neutral`, title "PR scanner: WARN (1 finding(s))", `scan`, `report` and `tests` green). This is also the end-to-end check of `BINARY-IN-TESTS` MEDIUM in Actions; PR #38 was a draft with one 256-byte zero file under `tests/files/`, never merged, closed with its branch deleted. INCOMPLETE, BLOCK and ERROR mappings still unconfirmed.
- **P2 Untested in Actions:** a PR from another account's fork, a genuinely incomplete scan, the missing-artifact fallback, the `report` job after a crashed `scan`.
- **P2 Pin bumps are manual** and a stale pin means the Action runs old code (#13 and the 774145e bump were done by hand, each as its own PR with one expected `SCANNER-TAMPER` warning). The bump PR is scanned by the old scanner. Consider a reminder or a check that compares the pin with `main`.
- **P2 Standing warnings** on edits to the scanner workflow, `.pr-scanner.yml` or CODEOWNERS until a suppression flow (FR-11) exists.
- **P3 Package the Action** (composite or Docker, versioned releases, adopter docs) so other repos do not copy the workflow. Later a GitHub App for org-wide installs and an audit store (FR-15).
- **P3 Protection:** when a second maintainer exists, set approvals to 1, turn Code Owner review back on, and add them to CODEOWNERS. Guard the owner account (passkey, no stray `repo` tokens). Check that private vulnerability reporting (SECURITY.md) is switched on.

### D. Features not built
- Suppression flow with authority and audit (FR-11, T-S07); config file read from the base branch (FR-12).
- **Sock-puppet signal (FR-18, from the owner's incident):** new or low-history accounts commenting or approving on a PR with open findings, wording as a signal not an accusation. Findings cannot be cleared by comments (FR-19, already stated in every report).
- Remaining obfuscation checks (FR-06: high-entropy strings, minified code in source directories, hidden Unicode; `EXEC-OBFUSCATED` covers decode-then-run only), dependency rules (FR-07: typosquats, new dependencies with install scripts, lockfile-only changes), exfiltration rules (FR-08), author-risk signals (FR-17).
- Optional LLM triage that can only raise severity (FR-13), redacted and opt-in (NFR-05).
- More ecosystems after npm and PyPI (Go, Rust, Maven): open question for the owner.

### E. Evidence still missing
- **Recall on real attacks: first measured 2026-11-10, 4 of 8 (`corpus_real/`, `docs/recall-real-attacks.md`).** Small n, reconstructed by the rule author, so an upper-leaning figure. Next: more cases (add new ones, do not re-score the old ones after tuning), an independently authored set, and cases for classes not yet covered (PR-title or branch-name injection, tarball-only payloads). References are verified through the API; only defanged excerpts are stored.
- An independently authored adversarial set; targeted samples of install-script and workflow changes; a fresh benign sample per tuning round.
- More incident detail from the owner (language, how it detected CI, where the binary went, how it was hidden) so fixtures can be faithful.
- Success-metric targets in `docs/00` are provisional. Current baseline on presumed-benign PRs: strict blocked-benign (every block of a benign PR, correct ones included) 3 of 684 (0.44%) and 1 of 300 (0.33%), warn about 2%, incomplete about 3%; the first 800-PR sample was 1.9% blocked before any fix.
- Mutation testing, coverage numbers, static analysis (bandit/semgrep), dependency audit (none needed: no dependencies).

### F. Housekeeping (outside the repo)
- Throwaway fork `sinan-can-demir/Hello-World`: rehearsal PRs #2-#4 still open, scratch issue #1 with several comments, workflow on `master`. Delete or close when done.
- GitHub App `pr-scanner-sandbox` still exists (private key deleted). Delete it unless it is reused.
- The real-world sample and results were first written to a temporary scratch directory; copies are now in `realworld/` (stripped of evidence text).

## Scoping notes (2026-11-11, owner asked which next items need scoping)
No scoping needed, just tests first: `SCANNER-TAMPER` only for the effective `CODEOWNERS` locations (root, `.github/`, `docs/`); reword the downgraded `CI-SECRETS` finding (it still says the secret is "encoded or sent over the network"). Needs the owner's OK, not scoping: make `tests` a required check pinned to the GitHub Actions app (risk: a flaky test then blocks every PR).

Needs scoping first:
- **Binary-change signal (xz gap).** Binary changes are common (images, fonts, blobs), so a naive signal is noisy. Questions: which paths count, what severity, and "binary changed in a test path while no source changed" as the shape. Measure how often it occurs in the existing samples before choosing.
- **New-dependency signal (event-stream gap).** The useful version needs registry data (package age, maintainers), meaning network calls beyond the GitHub API, which touches ADR-0004 (static, diff-only). An offline version could flag "new dependency plus an install script". Owner decision needed before any code.
- **5 MiB cap and bundle INCOMPLETE.** Done 2026-12-07, see the backlog entry in section B.
- **Adoption flow (first install on a repository).** See the next section.

**Decided 2026-11-11 (owner): whole-repository scanning is a non-goal (NG6 in `docs/00`).** This stays a PR scanner; scanning existing code is left to other tools in CI.

## Adoption flow: what happens when the scanner is first added to a repository (design notes, not yet verified on a fresh repo)
Today there is no packaged Action: an adopter copies `pr-scan.yml`, pins the scanner SHA, sets branch protection (`docs/branch-protection.md`) and, for public repositories, the Actions policy for `pull_request_target`. Consequences, from how GitHub works and from this repo's design:
1. **The PR that adds the workflow is not scanned by it.** `pull_request_target` runs the base branch's workflow, and the base has none yet. The first merge is a manual review. Nothing in the docs says so.
2. **Order matters.** If `PR scanner` is made a required check before the workflow is on the default branch, every PR waits on "Expected" forever. Merge the workflow first, then protect the branch (and a PR must run the check once for the name to appear in the UI picker).
3. **Only new diffs are scanned (by design, NG6).** Existing code is never read, so a repository that already contains something malicious sees nothing; adopters should keep a repository-wide scanner in CI alongside this one. Open PRs are scanned only on their next push or reopen (`opened`, `synchronize`, `reopened`).
4. **Day-one noise with no release valve.** About 2% of PRs warn and about 0.4% block on presumed-benign samples (tag-pinned actions, `id-token: write`, CODEOWNERS edits, legitimate installers). There is no suppression flow (FR-11), so the only ways past a block are changing the code or turning off enforcement. This is the biggest adoption problem.
5. **Unverified:** private repositories, fork PRs from other accounts, and a first install on a brand-new repository. The fork rehearsal started with the workflow already in place.
6. **Pin upkeep is manual**, and an adopter on an old pin runs old rules.
Candidate work: an adopter guide with the right order (workflow first, then protection, then the Actions policy), a one-command setup script, an explicit "first PR is not scanned" note, a suppression flow, and a rehearsal on a brand-new scratch repository.

## Bugs and lessons worth remembering
1. `||` was read as a pipe (`prebuild-install || node-gyp rebuild`). 2. Rules truncated lines at 4,000 chars, so padding hid payloads (fixed; padding must never help an attacker). 3. Five super-linear regexes (fixed with single-pass algorithms, not length bounds). 4. A fingerprint crash on lone surrogates.
5. **Python `$` also matches before a trailing newline**: `sha + "\n"` passed four validators. Use `\Z`.
6. **Token prefix survived truncation** of an echoed server error; scrub before truncating.
7. Bare 7-40 hex runs in prose autolink to commits on GitHub.
8. A blank added line chosen as evidence crashed a rule, and a rule crash turns the verdict into ERROR.
9. A new module was missing `if __name__ == "__main__"`; tests that call `main()` directly cannot see that. Test the real entry point.
10. The forged-report PR scanned clean until `SCANNER-TAMPER` existed.
11. Whole-file signal correlation fails on bundles; correlate by proximity, with distance in code characters.
12. Fixing a false positive can turn a block into an incomplete (the byte cap): re-scan real PRs after every fix, do not stop at the unit tests.

## Decisions and open questions for the owner
- Decided: rules first, LLM optional; never execute PR code; trust model ADR-0005 (base-branch workflow, two jobs, untrusted artifact); branch protection binding on everyone including the owner (0 approvals while solo, scan required, `enforce_admins` on); scanner pinned by commit SHA from this repo.
- Decided 2026-11-11: Apache-2.0 license, copyright held by the owner.
- Open: final language (ADR-0002); WARN as `neutral`; which ecosystems next; the original incident's details; whether and when to add a second maintainer; ~~how to treat third-party-API secrets in `CI-SECRETS`~~ (decided 2026-11-10: stay High).

## Session log
- **Session 1 (2026-11-02):** docs, threat model, engine, parser, 10 rules, corpus.
- **Session 2:** GitHub client and fetcher (fakes only).
- **Session 4 (2026-11-09, evening):** pushed PR #3, opened PR #4 (CI), then split #3 into #5-#7 for review; changed branch protection so the owner cannot skip the scan; reviewed and merged #4-#7 (two runner bugs fixed in review); diagnosed the `pull_request_target` brownout and added the Actions policy; moved attack-like test literals to a fixture file after our own scan blocked PR #3.
- **Session 3 (2026-11-09):** wired incomplete fetches into the verdict; reporter with escaping (verified on real GitHub); ADR-0005; `report_io`, `scan`, `report`, publisher; the workflow, rehearsed on a fork; `SCANNER-TAMPER` (found by the rehearsal); CODEOWNERS and branch protection; first real PRs through this repo; real-world runner and the 800-PR measurement; `EXEC-DROPPER` bundle fix; documentation refresh.

- **Session 5 (2026-11-10 to 11-11):** real-attack recall corpus (4/8), `EXEC-OBFUSCATED`, a fresh 684-PR sample and a 300-PR build-script sample, `EXEC-DROPPER`, `CI-SECRETS` and `CI-INJECT` false-positive fixes, strict NFR-03 accounting, About section, Apache-2.0 license, README rewrite, pin bump; #9 to #18 merged.

## How to resume
```
cd pr_scanner && git checkout main && git pull
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/python -m pytest                                  # about 1,000 tests
.venv/bin/python -m pytest -m perf                          # about 33 slow tests, about 5 min
.venv/bin/python -m pr_scanner.corpus corpus                # in-repo corpus metrics
.venv/bin/python -m pr_scanner.corpus corpus_real           # real-attack corpus (do not tune on it)
```
Suggested order (updated 2026-12-08): (1) the two recall gaps, which need owner scoping first (binary-change signal for xz; new-dependency signal for event-stream, which needs the ADR-0004 network decision); (2) the 1000-file cap (biome#13675, webpack#23217) and the workflow-context read limit of 50; (3) a suppression flow (FR-11) so false positives have a release valve; (4) another fresh sample after the next rule change. Owner items: the original incident's details, the fork red-team (including the split-across-3-PRs test), and a coverage measurement (`pytest --cov`, never measured). Done since this list was written: pin bumps through #33, `tests` as a required check, the vendored CODEOWNERS fix, `CI-UNPINNED` tag bumps (#30), the 16 MiB cap (#32), the actions policy check (confirmed 2026-12-07).
