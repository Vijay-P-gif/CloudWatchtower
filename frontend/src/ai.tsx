import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";

type Request = (
  path: string,
  body?: Record<string, unknown>,
  method?: string,
  signal?: AbortSignal,
) => Promise<any>;

type Evidence = {
  ref: string;
  record_id?: number;
  event_id?: string;
  time?: string;
  operation?: string;
  service?: string;
  identity?: string;
  actor?: string;
  resource?: string;
  outcome?: string;
  region?: string;
  error?: string;
};
type Reference = { ref: string; value: string };
type Fact = { ref: string; text: string };
type Advisory = {
  summary: string;
  observed_facts: Fact[];
  supporting_evidence_ids: string[];
  possible_interpretations: string[];
  missing_information: string[];
  recommended_next_steps: string[];
  limitations: string[];
  evidence: Evidence[];
  potential_impact: string[];
  rule_context: string;
  incident?: {
    executive_summary: string;
    technical_summary: string;
    status?: string;
    affected_identities: Reference[];
    affected_resources: Reference[];
    services: Reference[];
    timeline: Fact[];
    related_alerts: {
      id: number;
      rule?: string;
      severity?: string;
      evidence: string;
    }[];
    mappings: { id: string; name: string }[];
  };
};
type Job = {
  id: string;
  state: string;
  chunks: number;
  result?: Advisory;
  message?: string;
  feedback?: string;
};
type Health = {
  state: string;
  model?: string;
  message?: string;
  queued?: number;
  running?: number;
  resources?: { loaded: boolean; model_bytes?: number };
};
const active = ["queued", "generating", "validating"];
const status: Record<string, string> = {
  queued: "Queued for the local model.",
  generating: "Generating with the local model.",
  validating: "Checking evidence references.",
  cancelled: "Generation cancelled.",
  complete: "Advisory ready.",
};
const questions = [
  ["why", "Why did the alert trigger?"],
  ["identity", "Which identity is involved?"],
  ["before", "What happened before the trigger?"],
  ["resources", "Which resources appear in the evidence?"],
  ["related", "Are there related alerts?"],
  ["missing", "What evidence is missing?"],
  ["next", "What should I investigate next?"],
  ["legitimate", "Could this activity have a legitimate explanation?"],
];
const fields: [keyof Evidence, string][] = [
  ["event_id", "Event ID"],
  ["time", "Time (UTC)"],
  ["operation", "Operation"],
  ["service", "Service"],
  ["region", "Region"],
  ["identity", "Identity type"],
  ["actor", "Actor"],
  ["resource", "Resource"],
  ["outcome", "Outcome"],
  ["error", "Error code"],
];

function items(values: string[]) {
  return values.length ? (
    <ul>
      {Array.from(new Set(values)).map((value) => (
        <li key={value}>{value}</li>
      ))}
    </ul>
  ) : (
    <p>None in the selected evidence.</p>
  );
}

function AdvisoryView({
  result,
  close,
}: {
  result: Advisory;
  close: () => void;
}) {
  const incident = result.incident;
  const executive = incident?.executive_summary === result.summary;
  return (
    <>
      <h4>{executive ? "AI executive summary" : "AI advisory"}</h4>
      <p>{result.summary}</p>
      {incident ? (
        <details>
          <summary>Incident breakdown</summary>
          {!executive && (
            <>
              <h4>Executive summary</h4>
              <p>{incident.executive_summary}</p>
            </>
          )}
          <h4>Technical summary</h4>
          <p>{incident.technical_summary}</p>
          {incident.status && (
            <p>Recorded incident status · {incident.status}</p>
          )}
          <h4>Affected identities</h4>
          {items(
            incident.affected_identities.map((x) => `${x.value} [${x.ref}]`),
          )}
          <h4>Affected resources</h4>
          {items(
            incident.affected_resources.map((x) => `${x.value} [${x.ref}]`),
          )}
          <h4>AWS services</h4>
          {items(incident.services.map((x) => `${x.value} [${x.ref}]`))}
          <h4>Timeline</h4>
          {items(incident.timeline.map((x) => `${x.text} [${x.ref}]`))}
          <h4>Linked alerts</h4>
          {items(
            incident.related_alerts.map((x) =>
              [`Alert #${x.id}`, x.rule, x.severity, `[${x.evidence}]`]
                .filter(Boolean)
                .join(" · "),
            ),
          )}
          <h4>Existing MITRE ATT&amp;CK mappings</h4>
          {items(incident.mappings.map((x) => `${x.id} · ${x.name}`))}
        </details>
      ) : (
        <>
          <h4>Detection context</h4>
          <p>{result.rule_context}</p>
        </>
      )}
      <h4>Observed facts</h4>
      {items(result.observed_facts.map((x) => `${x.text} [${x.ref}]`))}
      <details>
        <summary>Evidence references ({result.evidence.length})</summary>
        <div className="ai-evidence">
          {result.evidence.map((e) => (
            <details key={e.ref}>
              <summary>
                {e.ref} · {e.operation || "Cloud event"}
                {result.supporting_evidence_ids.includes(e.ref) && " · Cited"}
              </summary>
              <dl>
                {fields
                  .filter(([key]) => e[key])
                  .map(([key, label]) => (
                    <ReactField
                      key={key}
                      label={label}
                      value={String(e[key])}
                    />
                  ))}
              </dl>
              {e.record_id && (
                <Link to={`/investigation/${e.record_id}`} onClick={close}>
                  Open investigation timeline
                </Link>
              )}
            </details>
          ))}
        </div>
      </details>
      <h4>Potential impact</h4>
      {items(result.potential_impact)}
      <h4>Possible legitimate explanations</h4>
      {items(result.possible_interpretations)}
      <h4>{incident ? "Outstanding questions" : "Missing information"}</h4>
      {items(result.missing_information)}
      <h4>
        {incident
          ? "Recommended investigation priorities"
          : "Investigation and defensive next steps"}
      </h4>
      {items(result.recommended_next_steps)}
      <h4>Limitations</h4>
      {items(result.limitations)}
    </>
  );
}

function ReactField({ label, value }: { label: string; value: string }) {
  return (
    <>
      <dt>{label}</dt>
      <dd>{value}</dd>
    </>
  );
}

export function InvestigationAssistant({
  kind,
  target,
  request,
  close,
}: {
  kind: "alert" | "incident";
  target: number;
  request: Request;
  close: () => void;
}) {
  const [health, setHealth] = useState<Health>();
  const [job, setJob] = useState<Job>();
  const [pending, setPending] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [feedbackPending, setFeedbackPending] = useState(false);
  const [message, setMessage] = useState("");
  const selected = useRef<string | undefined>(undefined);
  const current = useRef<Job | undefined>(undefined);
  const mounted = useRef(false);
  const loadingHealth = useRef<AbortController | undefined>(undefined);
  const busy = pending || (!!job && active.includes(job.state));

  async function refresh() {
    loadingHealth.current?.abort();
    const controller = new AbortController();
    loadingHealth.current = controller;
    try {
      const response = await request(
        "ai/health",
        undefined,
        "GET",
        controller.signal,
      );
      if (!controller.signal.aborted) setHealth(response);
    } catch {
      if (!controller.signal.aborted) setHealth({ state: "unavailable" });
    }
  }

  useEffect(() => {
    mounted.current = true;
    void refresh();
    return () => {
      mounted.current = false;
      loadingHealth.current?.abort();
      const last = current.current;
      if (last && active.includes(last.state)) {
        void request(`ai/jobs/${last.id}`, {}, "DELETE").catch(() => {});
      }
    };
  }, [request]);

  useEffect(() => {
    if (!job || !active.includes(job.state)) return;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    let failures = 0;
    const poll = async () => {
      try {
        const next: Job = await request(
          `ai/jobs/${job.id}`,
          undefined,
          "GET",
          controller.signal,
        );
        if (controller.signal.aborted) return;
        if (failures) setMessage("");
        failures = 0;
        current.current = next;
        setJob(next);
        if (active.includes(next.state)) timer = setTimeout(poll, 750);
        else {
          setCancelling(false);
          if (next.state === "failed") void refresh();
        }
      } catch (e) {
        if (!controller.signal.aborted) {
          setMessage(
            e instanceof Error ? e.message : "Advisory status unavailable.",
          );
          if (++failures < 3) timer = setTimeout(poll, 3000);
          else {
            setJob({ ...job, state: "failed" });
            setCancelling(false);
          }
        }
      }
    };
    timer = setTimeout(poll, 300);
    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [job?.id, request]);

  async function start(focus?: string) {
    selected.current = focus;
    setMessage("");
    setPending(true);
    try {
      const next: Job = await request("ai/jobs", {
        kind,
        target,
        task: focus ? "question" : kind === "alert" ? "explain" : "summarize",
        focus,
      });
      if (!mounted.current) {
        void request(`ai/jobs/${next.id}`, {}, "DELETE").catch(() => {});
        return;
      }
      current.current = next;
      setJob(next);
    } catch (e) {
      if (mounted.current)
        setMessage(e instanceof Error ? e.message : "Local AI unavailable.");
    } finally {
      if (mounted.current) setPending(false);
    }
  }

  async function cancel() {
    if (!job) return;
    setCancelling(true);
    try {
      await request(`ai/jobs/${job.id}`, {}, "DELETE");
    } catch (e) {
      setMessage(e instanceof Error ? e.message : "Cancellation unavailable.");
      setCancelling(false);
    }
  }

  async function feedback(value: string) {
    if (!job) return;
    setFeedbackPending(true);
    try {
      const response = await request(`ai/jobs/${job.id}/feedback`, { value });
      setJob((old) =>
        old && old.id === job.id
          ? { ...old, feedback: response.feedback }
          : old,
      );
      setMessage("Feedback recorded.");
    } catch (e) {
      setMessage(e instanceof Error ? e.message : "Feedback unavailable.");
    } finally {
      setFeedbackPending(false);
    }
  }

  async function copy(summary: string) {
    try {
      await navigator.clipboard.writeText(summary);
      setMessage("Summary copied.");
    } catch {
      setMessage("Clipboard unavailable. Select the summary to copy it.");
    }
  }

  const ready = health?.state === "ready";
  return (
    <section className="ai-assistant" aria-label="AI Investigation Assistant">
      <h3>AI Investigation Assistant</h3>
      <div className="ai-actions">
        <p className="ai-model" role="status">
          {!health
            ? "Checking local model…"
            : ready
              ? `Local model ready · ${health.model}`
              : health.state === "disabled"
                ? "Local AI is disabled."
                : health.state === "configuration_error"
                  ? "Local AI configuration is invalid."
                  : `Local model unavailable${health.model ? ` · ${health.model}` : ""}.${health.message ? ` ${health.message}` : ""}`}
        </p>
        {health && health.state !== "disabled" && (
          <button type="button" onClick={() => void refresh()}>
            Check model
          </button>
        )}
      </div>
      {health?.resources?.loaded && health.resources.model_bytes !== undefined && (
        <p className="ai-model">Ollama allocation · {Math.round(health.resources.model_bytes / 1048576)} MiB</p>
      )}
      {health?.state !== "disabled" && (
        <>
          <div className="ai-actions">
            <button
              type="button"
              className="primary"
              disabled={!ready || busy}
              onClick={() => void start()}
            >
              {kind === "alert" ? "Explain Alert" : "Summarize Incident"}
            </button>
            {job && active.includes(job.state) && (
              <button
                type="button"
                disabled={cancelling}
                onClick={() => void cancel()}
              >
                Cancel generation
              </button>
            )}
          </div>
          <details>
            <summary>Suggested investigation questions</summary>
            <div className="ai-actions">
              {questions.map(([focus, question]) => (
                <button
                  type="button"
                  key={focus}
                  disabled={!ready || busy}
                  onClick={() => void start(focus)}
                >
                  {question}
                </button>
              ))}
            </div>
          </details>
          <div className="ai-progress" role="status" aria-live="polite">
            {busy && <progress aria-label="Local generation progress" />}
            <span>
              {cancelling
                ? "Cancelling generation…"
                : pending
                  ? "Starting local generation…"
                  : job &&
                    (job.message ||
                      status[job.state] ||
                      "Advisory unavailable.")}
            </span>
          </div>
        </>
      )}
      {job?.result && (
        <>
          <AdvisoryView result={job.result} close={close} />
          <div className="ai-actions">
            <button
              type="button"
              onClick={() => void copy(job.result!.summary)}
            >
              Copy summary
            </button>
            <button
              type="button"
              disabled={busy || !ready}
              onClick={() => void start(selected.current)}
            >
              Regenerate response
            </button>
            <button
              type="button"
              disabled={feedbackPending}
              aria-pressed={job.feedback === "helpful"}
              onClick={() => void feedback("helpful")}
            >
              Helpful
            </button>
            <button
              type="button"
              disabled={feedbackPending}
              aria-pressed={job.feedback === "unhelpful"}
              onClick={() => void feedback("unhelpful")}
            >
              Unhelpful
            </button>
          </div>
        </>
      )}
      {job && !job.result && !busy && (
        <button
          type="button"
          disabled={!ready}
          onClick={() => void start(selected.current)}
        >
          Regenerate response
        </button>
      )}
      {message && <p role="status">{message}</p>}
    </section>
  );
}
