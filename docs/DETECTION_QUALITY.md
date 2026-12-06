# Detection quality evidence

The labelled regression corpus covers six detectors, not all 71 shipped
rules. All fixtures are synthetic. There is no captured ARTEX traffic and no
claim of production precision, recall or attribution.

Run the same strict gate as CI:

```bash
uv run python skills/detection-engineering/scoring/score.py --require-perfect --markdown
```

The gate fails on detector errors, false positives, missed labelled positives,
or predictions without labels. CI scores the full corpus even when only fixtures
or shared parsing code change. JSON results and the PR table retain per-detector
counts; aggregate counts mix event labels and finding labels and must not be
interpreted as a single operational accuracy estimate.

| Detector | Ground truth and negative controls |
| --- | --- |
| AWS access-key creation | Successful key creation; failed call, unrelated operation, wrong producer |
| Okta MFA fatigue | Three challenge events; two unrelated benign events |
| MCP tool drift | One expected deterministic finding in the synthetic proxy sample |
| Entra credential addition | Successful credential add; failed, unrelated operation, wrong producer and wrong class |
| Entra app-role grant | Successful service-principal app-role grant; same four negative controls |
| AWS enumeration burst | Exactly six events across five discovery calls; failed, wrong-producer, separate-principal and unlisted-API controls |

The enumeration corpus uses a finding label because this detector summarizes
calls and counts rather than retaining source event UIDs. Its existing unit
suite separately tests window and principal boundaries. Entra labels refer to
source UIDs; changing a finding identifier does not change the label. Fixtures
use documentation IP addresses and synthetic identities. Expected labels are
reviewable in `skills/detection-engineering/scoring/corpus.yaml`.

For an adoption decision, follow [ADOPTION_PILOT.md](ADOPTION_PILOT.md): collect
approved representative logs, label independently, record telemetry gaps and
legitimate administrative changes, measure alert volume and analyst outcomes,
and review results before changing response policy. An exact synthetic match
only demonstrates that the implemented rule meets these bounded examples.

## Ingestion memory bounds

Shared JSON framing defaults to `auto`: JSONL stays lazy; pretty-printed JSON
is buffered up to 16 MiB and 65,536 lines. Each line is limited to 1 MiB UTF-8.
The buffer cap also covers malformed first records and leading/trailing blank
lines. File-like streams use bounded `readline`; generic iterable producers
remain responsible for allocating each yielded string.

Set `CLOUD_SECURITY_INPUT_MODE=jsonl` for explicit streaming without document
sniffing, or `document` to require one bounded JSON document. Invalid modes or
exceeded limits fail the call. Partition large exports into bounded batches;
do not treat a framing cap as a total pipeline memory or throughput guarantee.
The framing tests prove early rejection on a large generated source, bounded
file reads, Unicode byte limits and preservation of supported JSON formats.
