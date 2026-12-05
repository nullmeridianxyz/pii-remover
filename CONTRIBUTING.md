# Contributing to NullMeridian PII Remover

Thanks for helping. This project removes personal data from AI traffic, so the rules below are about not leaking any of it ourselves and not fooling ourselves about accuracy.

## Setup

Node 22.18 or newer. No install step: the project has **zero runtime and zero dev dependencies**.

```sh
npm test            # all tests (unit, proxy end-to-end, SDK, firewall integration, guards)
npm run benchmark   # dev + holdout precision/recall per type
npm run build       # emit lib/*.js (what the npm package runs)
```

The Token Firewall integration test imports the firewall from `NULLMERIDIAN_FIREWALL_DIR` and is skipped if it is not there.

## Rules

1. **Synthetic data only.** Never commit real names tied to real people, real emails, phones, addresses, card numbers, IBANs, SSNs or keys, including your own. Use:
   - emails on reserved domains: `example.com/.org/.net`, any `*.example`, `*.test`, `*.invalid`
   - phones in fiction ranges: NANP `555-0100` to `555-0199` (geographic area codes, not toll-free), Ofcom `020 7946 0xxx` and `07700 900xxx`, ACMA's published fiction list
   - SSNs that were voided or can never be issued (`078-05-1120`, `219-09-9999`, area `000`, `666`, `9xx`)
   - published card test numbers (`4111 1111 1111 1111`, ...) and documentation IBANs and IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`, private ranges)

   `tests/benchmark.test.ts` and `tests/repo-hygiene.test.ts` enforce this and will fail your PR otherwise.
2. **No key literals, not even fake ones.** Generate test keys at runtime with `benchmark/fake.ts`. Provider-shaped strings in the repo trip secret scanners and teach people bad habits.
3. **Do not tune against the holdout.** `benchmark/holdout.ts` was frozen before any detector code existed. Its first run is kept verbatim in `benchmark/results/holdout-first-run.txt`. Improve detectors on the dev corpus (`benchmark/corpus.ts`) or the external set's *even* half; changes to holdout records must be label fixes or privacy edits, disclosed in the commit message.
4. **Report numbers honestly.** The external evaluation (`tools/eval-external.ts`, ai4privacy open-pii-masking-500k, CC BY 4.0, downloaded locally and never committed) is tuned on `--half even` and reported on `--half odd`. Paste real output into `benchmark/results/`; never round up, and never present dev or holdout scores as real-world accuracy.
5. **Fail closed.** Any new code path that can error while handling a request must refuse the request (no upstream call), not forward it unredacted. Add a test that proves the upstream was not called.
6. **Counts, never values.** Logs, metrics, errors and audit entries may contain entity types and counts only.

## Pull requests

- Keep `npm test` green and include the benchmark diff if detection changed.
- One topic per PR; explain any precision/recall movement per type.
- By contributing you agree your work is licensed under the MIT License (see `LICENSE`).
