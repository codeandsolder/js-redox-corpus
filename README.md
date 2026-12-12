# js-redox-corpus

Large-corpus acquisition, indexing, grading, and evaluation tooling for [js-redox](https://github.com/codeandsolder/js-redox).

This repository owns the **large/unpinned corpus workflow**: per-hash cataloging and provenance, semantic `sus-scan` sweeps, safe-deobfuscation progress ledgers, candidate materialization, classifier sampling, and optional LLM review. The js-redox repository remains focused on the engine, capture/decoding primitives, and small pinned regression corpora.

Corpus bodies and generated databases are intentionally not stored in Git.

Current aggregate results are tracked in [`RESULTS.md`](RESULTS.md).

## Checkout layout

By default the tools expect sibling checkouts:

```text
~/projects/js-redox/
~/projects/js-redox-corpus/
```

The default corpus data root is `js-redox/work/scum-corpus-20261007` in the sibling engine checkout, matching the existing capture catalog and its absolute source paths. Override the engine checkout with `JS_REDOX_ROOT` and the corpus data root with `JS_REDOX_CORPUS_ROOT`.

```bash
export JS_REDOX_ROOT=~/projects/js-redox
export JS_REDOX_CORPUS_ROOT=~/projects/js-redox/work/scum-corpus-20261007
```

Analyzer binaries must be supplied explicitly via `--sus-scan` and, for fresh deobfuscation, `--deobfuscate-safe`. Use a release build from the current engine checkout. For repeated native execution, build an explicit managed destination bundle in a new directory:

```bash
cd ~/projects/js-redox
cargo --destination-artifacts "$HOME/build/js-redox-corpus-tools" build --locked --release -p jsvm-lift --bin sus-scan --bin deobfuscate-safe
sccache --cargo-destination-list "$HOME/build/js-redox-corpus-tools"
```

Pass the absolute executable paths printed by the listing to the corpus commands. The corpus worker invokes those executables directly for each input; it does not rebuild or start Cargo per input. Keep the bundle unchanged throughout the run, then remove it when finished. Retained-output rescans only require `--sus-scan`; zero-residual review requires `--deobfuscate-safe` unless using `--dry-run`.

## Provenance

The initial tooling was extracted from `codeandsolder/js-redox` after these source commits:

- `78c587d` — incremental preclassification catalog
- `8f894c0` — browser-aware decoding and grading ledger
- `315b3cb` — incremental grading/resume fixes

Historical analysis rows retain their original contract identifiers. Current contracts are scanner v11 and post-deobfuscation v8. Numeric selector discovery is separate from actionable operator-dispatch evidence. Broad numeric-expression helpers remain visible as raw discovery, while the actionable MBA-helper signal requires a linear Boolean-arithmetic shape. The v11 change only reclassifies existing v10 candidates, so migration requires complete healthy v10 evidence with no MBA-helper signal in either raw or actionable kinds, no parser recovery, and exact UTF-8 scanned bytes verified by SHA-256. Historical rows from earlier contracts are not directly relabeled. For post grades the proof uses the scanned output hash, not the original input unless both hashes match; outputs already present as canonical bodies are also eligible. Unavailable or potentially affected output is left for reanalysis, rather than silently relabeling historical grades. Inherited grades have an explicit inherited pipeline ID carrying the original source pipeline and observation time; the progress report separates inherited and freshly executed latest grades. New default pipeline IDs include both repository commits, iteration cap and timeout. The deobfuscation cap defaults to 64 and can be set with `--max-iterations`. Scanner completeness and deobfuscator completeness are separate fields; historical unknowns remain unknown. Fresh runs require the engine's v4 proof report and record its exact completion outcome (fixed point, iteration limit, cycle, or preserved opaque source). Preserved input is scanned but never counted as completed deobfuscation. Zero-signal grades are detector observations, not proof of completed deobfuscation. Automated zero-residual review requires both analyses complete and the reproduced output hash to match its grade.

## Candidate-set semantics

Candidate materialization operates on canonical semantic bodies. A transport body with an `exact:*` representation edge to a browser/runtime source remains in the provenance database, but is excluded from candidate lists so one executed program is not graded twice under two byte representations.

Fatal parser inputs are tracked separately from analyzable residual work:

- `semantic-invalid.txt` / `known-invalid.txt` — final parser-fatal bodies; retained for provenance/diagnostics, not optimization work.
- `semantic-actionable.txt` / `known-residual.txt` — non-fatal bodies with at least one actionable cluster (`actionable_top_score > 0`).
- `semantic-weak-signals.txt` / `known-weak-signals.txt` — non-fatal bodies with actionable primitives that never form a cluster at the configured threshold. Evidence is preserved, but these do not count as residual debt.
- `semantic-zero.txt` / `known-zero.txt` — non-fatal bodies with no actionable signals at all.
- `deob-unfinished.txt` — bodies whose latest deobfuscator report explicitly did not reach analysis completion.
- `contract-rescan.txt` — previously graded canonical bodies without a current-contract result after selective migration; regrade these to restore complete coverage.
- `quick-focus.txt` — clustered residual work worth improving next; weak-only and known-invalid bodies are intentionally excluded.

`semantic-untested.txt` should therefore be empty after a complete semantic pass over the canonical corpus. A non-empty file means genuinely missing semantic work, not an alternate transport representation.


### Regrade retained outputs without repeating deobfuscation

Use `uv run --no-project python scripts/update-corpus-progress.py --candidate contract-rescan --scan-retained-outputs --sus-scan /path/to/sus-scan` with the current scanner to fill missing current-contract grades from exact retained output bytes. Successful prior deobfuscation is rescanned as `.js`; a prior refusal uses the original input's extension. Output digest and size are checked against the prior record. A distinct inherited-rescan pipeline records the previous contract, pipeline, observation time, and scanner binary SHA-256; it never counts as fresh deobfuscation. Existing current grades are not replaced, and unavailable or mismatched outputs are not substituted with original input bytes.


### Measure one pinned fresh pipeline

Use the exact pipeline ID emitted by the grader (optionally with a pinned
SHA-256 / byte-count / path TSV population). This excludes other fresh runs
and inherited rows, distinguishes detector-zero from completed analysis, and
emits separate missing, invalid, unqualified and qualified residual frontiers:

```bash
uv run --no-project python scripts/report-corpus-pipeline.py \
  --pipeline-id "$pipeline" --manifest /path/to/manifest.tsv \
  --frontier-dir /path/to/frontier
```

An optional `--baseline-contract` and `--baseline-pipeline` pair measures
transitions from that exact prior clustered population. Different scanner
contracts may change detector classifications independently of deobfuscation.
