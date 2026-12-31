# Examples

All examples are synthetic. They contain no real vulnerabilities, credentials or people.

| Path | Contents |
|---|---|
| [`demo/`](demo/README.md) | A small vulnerable project, its patch and a script that verifies both |
| [`reports/`](reports/README.md) | The same report in all four supported formats, with a field reference |
| [`evidence-bundle.example.json`](evidence-bundle.example.json) | An unsigned evidence bundle |
| [`evidence-bundle.example.md`](evidence-bundle.example.md) | The Markdown summary of that bundle |
| [`logs/`](logs/) | The logs that the bundle refers to |
| [`policy.yml`](policy.yml) | The default routing policy |
| [`assist-policy.yml`](assist-policy.yml) | An allowlist for assisted completion |

To check the example bundle without Docker:

```sh
proofgate bundle verify --bundle examples/evidence-bundle.example.json
```

The commits in the example reports and bundle do not exist, so `proofgate verify` cannot run them.

To regenerate the bundle, summary and logs, run `go run ./tools/genexample`.
