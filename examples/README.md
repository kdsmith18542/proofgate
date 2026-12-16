# ProofGate examples

Everything here is synthetic: fictional projects, `example.invalid` URLs and
fake commit IDs. No real vulnerability, credential, reporter or customer data
is included.

| Path | What it is |
|---|---|
| [`reports/`](reports/README.md) | Four report encodings for the same fictional claim: normalized JSON, Markdown, exported GitHub issue and exported GitHub advisory. Format reference lives there. |
| [`evidence-bundle.example.json`](evidence-bundle.example.json) | A real, sealed bundle produced by `evidence.Build` / `Seal` / `Write` for a synthetic six-run scenario (three before, three after). Its `bundle_id` matches its content. It is unsigned; `bundle verify --public-key` will reject it as unsigned. |
| [`evidence-bundle.example.md`](evidence-bundle.example.md) | The Markdown summary rendered from that bundle. |
| [`logs/`](logs/) | Stored log artifacts referenced by the example bundle. Artifact paths are relative to this `examples/` directory (the bundle uses `logs/before-1.log`, …). |
| [`demo/`](demo/README.md) | A standalone synthetic vulnerable checkout project with a patch, reproducer and `run-demo.sh` end-to-end script (PG-108). |
| [`policy.yml`](policy.yml) | Default declarative triage policy: reproduced → triage; missing/not-reproduced → evidence follow-up; inconclusive → manual review. |
| [`assist-policy.yml`](assist-policy.yml) | Example strict allowlist policy for explicitly opted-in agent-assisted completion (`--assist`); edit the exact report source and repository. |

The example bundle can be checked without Docker, a repository or network:

```text
proofgate bundle verify --bundle examples/evidence-bundle.example.json
```

It should report `Verdict: reproduced`, a valid schema and a matching bundle ID.
It is unsigned, so that command verifies consistency, not authenticity. To
exercise signing without Docker, run `proofgate keygen`, replace `--bundle` with
a bundle signed by that key using `proofgate verify --sign-key`, then pass
`--public-key` to `bundle verify`.

The example bundle's commit IDs deliberately do not exist in this repository.
Running `proofgate verify` on these fixtures would return `needs_information`
for an unknown commit; use the [quickstart](../docs/quickstart.md) to build a
real local scenario.

The example artifacts are regenerated with:

```text
go run ./tools/genexample
```

The evidence package test `TestShippedExampleBundle` verifies the JSON, hashes
the logs, and checks that the Markdown matches `RenderMarkdown`.
