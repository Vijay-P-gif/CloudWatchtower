# Local AI evaluation

This evaluation uses synthetic records. Cases cover failed login, root activity, IAM changes, security groups, CloudTrail, unusual regions, approved changes, false positives, incomplete and conflicting evidence, duplicates, and instruction-like text in log fields. The runner uses the same evidence projection, model envelope, Ollama client, schema validator and advisory renderer as the application. [Scenario dataset](../sample-logs/synthetic/ai-scenarios.json) · [Evaluation runner](../scripts/evaluate_ai.py)

## Deterministic and mocked tests

| Check | Actual result |
| --- | --- |
| Deterministic projection | 30/30 scenarios passed minimization and redaction assertions |
| Mocked valid advisory | 30/30 passed validation and rendered grounded facts and the expected check |
| Mocked forged citation | 30/30 rejected because `E999` was outside the current evidence |
| SQLite and PostgreSQL API tests | Both suites covered demo/live and account isolation, job ownership, signed audit and feedback, provider availability, malformed frames, timeout, cancellation and bounded concurrency |
| Browser coverage | Microsoft Edge exercised the existing application, AI disabled state, and the active advisory workflow with a local Ollama protocol fixture |

The mock plans use the expected check for each scenario. Accuracy on those plans tests application wiring. Account and mode isolation are exercised with actual database links in the backend tests. A separate authenticated smoke test submitted an alert to `qwen2.5:1.5b` through FastAPI, verified the returned E1 citation, recorded feedback and checked the signed audit chain.

## Real model methodology

The machine reported 15.73 GiB of physical memory. The Ollama daemon was version 0.40.26. The evaluator used a loopback-only process with cloud disabled, one parallel request, one loaded model, and `keep_alive=0` for each generation. Models used the same prompt schema, context and output limits.

- **Valid** means Ollama returned a complete response and CloudWatchtower accepted the schema, vocabulary and reference agreement. Failed requests stay in the denominator.
- **Citation accuracy** compares the cited IDs from accepted responses with the authorized fixture projection. **Secondary coverage** checks whether the model cited at least one linked record in a multi-event fixture.
- **Expected check** measures whether the advice included the fixture’s predefined investigation step. Valid output can still omit that step. Advice relevance and approval decisions require analyst review.
- **Unsupported claims** counts unsupported factual statements visible after validation. Facts are rendered from server evidence and the model cannot write freeform claims. Rejected or unavailable requests produce no advisory and are excluded from the factual accuracy and citation denominator.
- **Peak RSS** is the highest sampled Windows working set of the isolated Ollama process tree during the attempt. The method samples approximately every 300 ms and can miss shorter peaks. RSS also excludes other applications, model files on disk and GPU allocations.
- **Dashboard responsiveness** compares seven baseline calls to the existing authenticated overview with calls issued during the same local inference run on 251 synthetic SQLite events. It reports request latency, including HTTP and query time inside the test client.
- **Cancellation** waits for the first content frame, cancels the inference client coroutine, and checks local model availability again. The turnaround measures client stream closure.

The initial eight scenarios were 01, 06, 10, 16, 20, 24, 26 and 28. The 1.5B model returned eight valid advisories, cited all 15 selected IDs correctly, cited linked records in all six multi-event cases, and included the expected check in seven cases. On root console case 06 it omitted the root-specific check.

The initial 7B run returned valid advisories for 01 and 06. The six following requests failed provider availability, and the 8B tag check at the end of that session failed against its shared daemon. Both larger models were retried in separate daemons. The 8B model accepted case 10 and failed on 20. The 7B daemon’s retry failed its availability check before generation. The first retry evaluated 10 and 20 because PowerShell stripped leading zeroes from the unquoted case list. The runner now normalizes fixture IDs and rejects unknown values.

| Model | Valid / submitted | Correct citations | Expected check among valid | Median valid response | Peak Ollama RSS | Dashboard before → during | Cancellation after first content |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `qwen2.5:1.5b` | 8/8 | 15/15 | 7/8 | 9.38 s | 1,261.0 MiB | 32.7 → 36.0 ms | Closed in 3.41 ms and model health remained ready |
| `qwen2.5-coder:7b` | 2/8 | 5/5 | 1/2 | 37.35 s | 4,949.2 MiB | 25.4 → 32.45 ms | Provider unavailable when cancellation was attempted |
| `qwen3:8b` | 1/2 | 2/2 | 1/1 | 40.47 s | 5,787.4 MiB | 39.5 → 51.8 ms | Provider unavailable when cancellation was attempted |

All 11 accepted responses passed the factual rendering check. No unsupported factual statement surfaced in those outputs. Seven submitted requests failed availability. Dashboard medians during inference use 24, six and three samples respectively. The small model sent its first content in 4.66–6.45 seconds. The valid 7B requests sent their first content in 19.38–22.32 seconds, and the 8B request sent its first content in 24.68 seconds.

For the two cases submitted to all three models, the 1.5B model completed IAM permissions case 10 in 9.82 seconds and CloudTrail case 20 in 9.38 seconds. The 7B requests failed availability for both. The 8B model completed case 10 in 40.47 seconds and failed availability for case 20. The sample supports using the 1.5B model for this laptop workload. It is too small to estimate general model accuracy, and the cause of the intermittent provider failures was not confirmed.

## Reproduce

~~~powershell
.\.cw\Scripts\python.exe scripts/evaluate_ai.py
.\.cw\Scripts\python.exe scripts/evaluate_ai.py --real --output private/phase5-ai-results.json
.\.cw\Scripts\python.exe scripts/evaluate_ai.py --real --models 'qwen3:8b,qwen2.5-coder:7b' --cases '10,20' --output private/phase5-ai-large-retry.json
~~~

Use `--cases all` to submit all 30 cases to each selected model. The real run expects preinstalled model tags. The initial harness created a root-level scratch SQLite file before its isolated database settings took effect. Its contents were verified to be one evaluation user and synthetic demo data before cleanup. The evaluator now sets the database configuration before importing database-backed code and checks the resolved path and empty schema before running migrations.
