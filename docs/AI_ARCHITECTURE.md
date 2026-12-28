# Local AI-assisted investigation

CloudWatchtower uses an optional local language model to select investigation advice for an alert or incident. CloudWatchtower supplies the recorded facts, timestamps, affected fields, citations, detection metadata and MITRE ATT&CK mappings. An analyst reviews the advisory alongside the evidence.

## From a language model to a local investigation

Artificial intelligence describes systems that use learned or programmed patterns to perform tasks. A large language model (LLM) generates text by predicting the next token from a sequence. A token can be a word, part of a word or punctuation. The context window is the model’s input and output budget. A parameter is a learned numerical value. More parameters often increase memory and compute needs, and useful advice still depends on the task and evidence. Quantization stores model weights with lower precision to reduce memory use.

Ollama is the local HTTP service that loads an installed model into a runner and streams its output. Inference is the act of using the model’s existing weights to produce a response. FastAPI is the Ollama client. The browser uses its existing CloudWatchtower session for each job, poll, cancellation and feedback request. Ollama supports offline inference and a cloud-disabled mode. [Ollama FAQ](https://docs.ollama.com/faq) · [Ollama streaming](https://docs.ollama.com/capabilities/streaming)

~~~mermaid
sequenceDiagram
    actor Analyst
    participant UI as Alert or incident dialog
    participant API as FastAPI and job queue
    participant DB as Scoped event index and signed audit
    participant Model as Loopback Ollama
    Analyst->>UI: Explain, summarize, or select a question
    UI->>API: Authenticated job request
    API->>DB: Check target, read bounded evidence, sign request metadata
    API->>Model: Send approved event codes and response schema
    Model-->>API: Stream structured advisory choices
    UI->>API: Poll status or cancel
    API->>API: Validate choices and citations, render recorded facts
    API->>DB: Sign result metadata
    API-->>UI: Return advisory and expandable evidence
    Analyst->>UI: Submit feedback
    UI->>API: Helpful or unhelpful
    API->>DB: Sign feedback metadata
~~~

## Follow one request through the code

| Step | Where to look | What happens |
| --- | --- | --- |
| 1. Select the investigation | [InvestigationAssistant](../frontend/src/ai.tsx) | The alert or incident dialog sends a record ID, task and optional question ID. React renders returned fields as text. |
| 2. Admit a job | [Manager and routes](../backend/ai_api.py) | FastAPI authenticates the current session and checks visibility. The manager enforces the per-user rate and bounded queue. One inference runs at a time by default. |
| 3. Collect evidence | [load and observation](../backend/ai_evidence.py) | The alert’s event anchors the mode and cloud account. Explicit evidence links, and same-account correlation links for an incident, identify candidate rows. An unknown account permits the anchor alone. The projection uses allowed service, operation, identity, outcome and error codes. |
| 4. Minimize the prompt | [envelope](../backend/ai_advice.py) | Build request-local IDs such as `E1`, safe event categories, relative temporal order and presence flags. Original event IDs, actor and resource labels, exact timestamps, notes and raw event data stay on the application side. |
| 5. Ask Ollama | [Ollama.generate](../backend/ollama_local.py) | Check the configured tag against local installed models, then stream `/api/chat` with a response schema, token limits, no tools and a zero keep-alive. The queue and provider share a deadline. Cancellation closes the active HTTP stream. |
| 6. Ground and validate | [validate and render](../backend/ai_advice.py) | Parse the allowed object. Reject extra or duplicate keys, unexpected values, repeated citations and IDs outside the current snapshot. Require the anchor and agreement between cited and observed IDs. Render observations from the projection and advice from trusted templates. |
| 7. Record activity | [audit_job](../backend/ai_api.py) and [audit chain](../backend/audit_log.py) | Sign user ID, time, target, model, job, duration, outcome, validation and optional feedback. A completed advisory becomes visible after its terminal audit entry is written. |

Structured output constrains the shape and allowed values of a model’s answer. CloudWatchtower passes a JSON schema to Ollama and checks the stream’s final object in Python. In SOC work, evidence grounding means being able to trace a statement to a specific record. The label `E1` refers to the detection’s anchor. Each result links the reference back to the investigation timeline. [Ollama structured outputs](https://docs.ollama.com/capabilities/structured-outputs)

The validator first compares each model value with the options for this request. It then makes sure the trigger is present and the cited IDs match the observed facts. Both checks run before `render` reads the authorized records.

~~~python
if ("E1" not in plan.observed_facts
        or set(plan.supporting_evidence_ids) != set(plan.observed_facts)):
    raise InvalidPlan("Unsupported citation")
~~~

A hallucination is a plausible statement a model makes without evidence. Here the model can still choose broad advice or overlook a useful linked record. The backend controls factual wording and maps each valid choice to known guidance. Observed facts, possible explanations, potential impact and next steps appear under distinct labels. Approval, effective exposure and intent require corroboration.

Prompt injection occurs when text supplied as data tries to act as an instruction. A malicious resource name or note can contain arbitrary text. The inference payload represents an actor or resource only as a presence flag. The display projection limits field types and applies the existing redactor and credential-pattern filtering. Exact links are looked up by scope, account, region and event reference. Legacy links are resolved within the anchor account. FastAPI checks each job and feedback request against the authenticated user and mode.

## Run and operate

The default is `AI_ENABLED=0`. Keep Ollama on loopback and enable cloud-disabled mode. On Windows, if the Ollama tray app already owns the port, use a free loopback port for the cloud-disabled instance. Run in an Ollama terminal.

~~~powershell
$env:OLLAMA_HOST = '127.0.0.1:11435'
$env:OLLAMA_NO_CLOUD = '1'
$env:OLLAMA_NUM_PARALLEL = '1'
$env:OLLAMA_MAX_LOADED_MODELS = '1'
ollama serve
~~~

Confirm the startup log says `Ollama cloud disabled: true`. Check installed tags from another terminal, select one of the returned names, and start CloudWatchtower from the project root.

~~~powershell
Invoke-RestMethod 'http://127.0.0.1:11435/api/tags' |
  Select-Object -ExpandProperty models | Select-Object name, size
$env:AI_ENABLED = '1'
$env:AI_OLLAMA_URL = 'http://127.0.0.1:11435'
$env:AI_MODEL = 'qwen2.5:1.5b'
.\.cw\Scripts\python.exe scripts/local.py
~~~

Restart CloudWatchtower with `$env:AI_ENABLED = '0'` to disable inference. The AI panel reports an invalid local configuration or missing model. The normal dashboard, detection rules and investigation controls run independently.

| Variable | Default | Accepted values |
| --- | --- | --- |
| `AI_ENABLED` | `0` | Set to `1` to opt in |
| `AI_OLLAMA_URL` | `http://127.0.0.1:11434` | HTTP loopback with optional port. The client normalizes `localhost` to `127.0.0.1`. |
| `AI_MODEL` | `qwen2.5:1.5b` | Exact installed local tag |
| `AI_TIMEOUT_SECONDS` | `120` | 5–300 seconds including queue time |
| `AI_CONTEXT_TOKENS` | `4096` | 2,048–8,192 tokens |
| `AI_RESPONSE_TOKENS` | `450` | 160–768 tokens |
| `AI_MAX_EVIDENCE` | `8` | 1–12 event records |
| `AI_CONCURRENCY` | `1` | 1–2 inferences per process |
| `AI_QUEUE_SIZE` | `2` | 0–8 waiting jobs per process |

Use a single CloudWatchtower worker for one installation-wide queue and per-user limit. Each user can start six requests per rolling minute. The process holds at most 48 job records and expires completed jobs after 15 minutes. The evidence budget preserves the trigger and recent linked records. Ollama’s running-model list reports allocations for the configured model. The operating-system working set measures resident process memory separately. [Ollama running models](https://docs.ollama.com/api/ps)

## Evaluate changes

The first command covers the 30 deterministic and mock scenarios. The real run uses the same selected cases for each installed model, a temporary demo database and a separate cloud-disabled loopback daemon. It measures cold response time, factual citation agreement, check selection, cancellation, sampled working set and overview response time during inference. Choose a fresh JSON output path for each run.

~~~powershell
.\.cw\Scripts\python.exe scripts/evaluate_ai.py
.\.cw\Scripts\python.exe scripts/evaluate_ai.py --real --output private/phase5-ai-results.json
.\.cw\Scripts\python.exe -m pytest -q backend
.\.cw\Scripts\python.exe scripts/local.py --test --test-ai
~~~

The panel offers eight predefined question types. Small models may choose low-priority guidance or produce an unusable response under resource pressure. The evaluation reports focused check selection separately from schema validity and reference correctness.
