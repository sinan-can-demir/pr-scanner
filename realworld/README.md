# Real-world measurement data

What the scanner did on **800 recently merged pull requests from 32 public repositories** (25 each,
sampled 2026-11-09 with `python -m pr_scanner.realworld`). References and results only: no third-party
code and no evidence snippets are stored.

| File | Content |
|---|---|
| `sample-2026-11-09.json` | the sample: repo, PR number, head SHA |
| `results-2026-11-09.json` | one record per PR: outcome, rules fired (rule, severity, file, line), fetch notes |
| `labels-2026-11-09.json` | my hand label and cause for every block, warn and incomplete |

The results were produced by the scanner at commit `3a676cf`, before the `EXEC-DROPPER` fix for compiled
bundles (`0e55018`). Merged PRs from well-known projects are only *presumed* benign, which is why every
flag was read and labelled. A rule that was tuned on this sample no longer has independent evidence here;
take a fresh sample (`sample` then `run`) after tuning. Headline numbers and the backlog are in
`docs/PROGRESS.md`.

Reproduce: `GITHUB_TOKEN=... python -m pr_scanner.realworld run --manifest realworld/sample-2026-11-09.json --results out.json`

## Second, fresh sample (2026-11-10)
684 PRs from 35 repositories that were **not** in the first sample, scanned at `e95f51e` (`sample-`, `results-` and `labels-2026-11-10.json`). Evidence snippets are stripped from the results. 6 PRs that first failed with a connection error were re-run once and are recorded with the re-run result. Numbers and caveats: `docs/PROGRESS.md`.

## Validation sample (2026-11-10)
543 PRs from 28 further repositories (`*-2026-11-10-validation.json`), scanned at `d5337cd` to check the `EXEC-DROPPER` package-manager-spawn exemption on repos not used before. 0 blocks, 6 warns (all workflow rules), 0 incomplete, 0 errors; no `EXEC-DROPPER` finding at all, so it cannot show whether the exemption fired. Evidence snippets are stripped.

## Build-script sample (2026-11-10)
300 PRs from 12 further repositories chosen for shell build scripts (`*-2026-11-10-build-scripts.json`), scanned at `861abb1`. 295 pass, 4 warn, 1 block (a prebuilt-binary installer, rule-correct), 0 incomplete, 0 errors. The new source-build cap did not fire on any PR here. Evidence snippets are stripped.

## Fresh sample after the 16 MiB cap (2026-12-08)
612 PRs from 34 repositories **not used in any earlier sample** (`*-2026-12-08.json`), scanned at `6f2f326` (#32). 603 pass, 8 warn, 0 block, 1 incomplete (biomejs/biome#13675, 1,159 files over the 1000-file cap), 0 errors. Strict blocked-benign 0 of 612 (95% upper bound about 0.6%). Evidence snippets are stripped.

## Binary-change measurement (2026-12-08)
2,937 usable PRs from all five samples (`binary-signal-2026-12-08.json`): paths and counts of binary-looking files only, from the GitHub files API (no patch and 0 line changes). Over-counts (empty files, PRs over the 3,000-file listing cap). Used to choose the `BINARY-IN-TESTS` severities; see `docs/PROGRESS.md`.
