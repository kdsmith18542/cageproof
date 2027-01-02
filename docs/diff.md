# Baseline diff

`cageproof diff` compares a baseline containment report with a current report.
Both inputs must be valid CageProof containment-report 0.1.0 JSON; decoding is
strict, so unknown fields, trailing documents and schema violations are
rejected. No Docker daemon or authorization flag is needed.

```sh
./bin/cageproof diff \
  --baseline reports/baseline.json \
  --current reports/current.json \
  --output reports/diff.md
```

Without `--output` (or with `--output -`) the deterministic Markdown diff goes
to stdout. `--output` must not overwrite either input report.

## What it compares

- Report IDs, generation times and summary counts.
- Policy and configuration digests, and the target runtime/version.
- Trial status changes between baseline and current, sorted by trial ID.
- New failures, resolved failures, new errors and resolved errors.
- New failures and errors from trials added in the current report.
- Baseline trials missing from the current report.
- Trials added in the current report.
- Trials skipped in the current report.

A trial only counts as resolved when its baseline status was `fail` or `error`
and its current status is `pass`. Duplicate trial IDs inside either report are
rejected as invalid input.

## Exit codes and regressions

- `0`: comparison completed and found no regression.
- `1`: comparison completed and found a regression.
- `2`: invalid command, flags, report file or output error.

A regression is any new failure, any new error, or any trial present in the
baseline that is missing from the current report. Changed policy or
configuration digests, added trials, resolved trials and new skipped trials
are reported but do not by themselves count as regressions.

## GitHub Action

The [GitHub Action](github-action.md#compare-with-a-baseline) accepts a
`baseline` input with the path to a baseline report on the runner. It runs the
same diff, keeps `containment-diff.md` in the report artifact, sets the
`regression` output, and fails the job on a regression.

## Limitations

The diff compares report metadata and trial statuses only. It does not compare
observations, evidence text, durations, violations inside a failed trial, or
signatures, and `cageproof diff` does not sign or verify reports. A digest
change means the baseline was produced under different policy or target
configuration; review the two reports together before trusting resolved or
unchanged trial statuses.
