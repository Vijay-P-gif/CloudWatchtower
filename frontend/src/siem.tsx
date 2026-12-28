import { useEffect, useState, type FormEvent } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";

type Row = Record<string, any>;
type Request = (
  path: string,
  body?: Row,
  method?: string,
  signal?: AbortSignal,
) => Promise<any>;
type Owner = { id: number; name: string };

const outcomes = [
  "Recorded failure",
  "No recorded API error",
  "Unknown outcome",
];
const severities = ["Critical", "High", "Medium", "Low", "Informational"];
const caseStatuses = [
  "Open",
  "Investigating",
  "Resolved",
  "False Positive",
  "Reopened",
];
const fields = [
  ["event_id", "Event ID"],
  ["name", "Event name"],
  ["account", "AWS account alias"],
  ["actor", "IAM identity alias"],
  ["identity", "Identity type"],
  ["ip", "Source IP or alias"],
  ["region", "AWS region"],
  ["source", "AWS service"],
  ["resource", "Resource alias"],
  ["error", "Error code"],
  ["rule", "Detection rule ID"],
];
const shared = [
  "region",
  "source",
  "outcome",
  "severity",
  "rule",
  "incident_status",
  "start",
  "end",
];

function timestamp(value?: string) {
  return value ? value.slice(0, 19).replace("T", " ") + " UTC" : "—";
}

function dateInput(value?: string) {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  const local = new Date(date.getTime() - date.getTimezoneOffset() * 60000);
  return local.toISOString().slice(0, 19);
}

function dateField(value: FormDataEntryValue | null) {
  return value ? new Date(String(value)).toISOString() : undefined;
}

function selectOptions(values: string[]) {
  return values.map((value) => (
    <option key={value} value={value}>
      {value}
    </option>
  ));
}

function ErrorNotice({ error }: { error: string }) {
  return error ? <p role="alert">{error}</p> : null;
}

function Evidence({ rows }: { rows: Row[] }) {
  if (!rows.length) return <p>No matching events</p>;
  return (
    <ol className="evidence-timeline">
      {rows.map((row) => (
        <li key={row.id}>
          <div className="tools">
            <div className="grow">
              <Link to={"/investigation/" + row.id}>
                <strong>{row.name || "AWS event"}</strong>
              </Link>
              <p>
                {row.eventId} · {timestamp(row.time)}
              </p>
            </div>
            <span>{row.region || "Unknown region"}</span>
            <span>{row.outcome || "Unknown outcome"}</span>
          </div>
          <p>{[row.actor, row.resource, row.ip].filter(Boolean).join(" · ")}</p>
          <details>
            <summary>Redacted event JSON</summary>
            <pre>{JSON.stringify(row, null, 2)}</pre>
          </details>
        </li>
      ))}
    </ol>
  );
}

function SearchChoices({ filters }: { filters: Row }) {
  return (
    <>
      {fields.map(([field, title]) => (
        <label key={field}>
          {title}
          <input
            name={field}
            defaultValue={filters[field]}
            maxLength={160}
            type={field === "rule" ? "number" : "text"}
            min={field === "rule" ? 1 : undefined}
            max={field === "rule" ? 36 : undefined}
          />
        </label>
      ))}
      {[
        ["outcome", "Outcome", outcomes],
        ["severity", "Severity", severities],
        ["incident_status", "Incident status", caseStatuses],
      ].map(([field, title, values]) => (
        <label key={String(field)}>
          {title as string}
          <select
            name={String(field)}
            defaultValue={filters[String(field)] || ""}
          >
            <option value="">Any</option>
            {selectOptions(values as string[])}
          </select>
        </label>
      ))}
      <label>
        From (local time)
        <input
          type="datetime-local"
          name="start"
          step="1"
          defaultValue={dateInput(filters.start)}
        />
      </label>
      <label>
        To (local time)
        <input
          type="datetime-local"
          name="end"
          step="1"
          defaultValue={dateInput(filters.end)}
        />
      </label>
    </>
  );
}

export function EventSearch({ request }: { request: Request }) {
  const location = useLocation();
  const navigate = useNavigate();
  const [active, setActive] = useState<Row>({});
  const [form, setForm] = useState<Row>({});
  const [formRevision, reset] = useState(0);
  const [sort, setSort] = useState("newest");
  const [cursors, setCursors] = useState<(string | null)[]>([null]);
  const [result, setResult] = useState<Row>();
  const [personal, setPersonal] = useState<Row>({ history: [], saved: [] });
  const [error, setError] = useState("");
  const [share, setShare] = useState("");
  const [pending, setPending] = useState(false);
  function apply(filters: Row) {
    setForm(filters);
    reset((n) => n + 1);
    setCursors([null]);
    setActive({ ...filters });
    setShare("");
  }
  function loadPersonal() {
    return request("siem/searches").then(setPersonal);
  }
  useEffect(() => {
    const params = new URLSearchParams(location.search);
    const preset: Row = {};
    for (const field of shared) {
      const value = params.get(field);
      if (value) preset[field] = field === "rule" ? Number(value) : value;
    }
    apply(preset);
  }, [location.search]);
  useEffect(() => {
    const stop = new AbortController();
    setPending(true);
    setError("");
    request(
      "siem/search",
      { filters: active, sort, cursor: cursors.at(-1) },
      "POST",
      stop.signal,
    )
      .then((response) => {
        if (!stop.signal.aborted) {
          setResult(response);
          loadPersonal().catch(() => {});
        }
      })
      .catch((err: Error) => {
        if (err.name !== "AbortError") setError(err.message);
      })
      .finally(() => {
        if (!stop.signal.aborted) setPending(false);
      });
    return () => stop.abort();
  }, [active, sort, cursors]);
  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const filters: Row = {};
    for (const [field, raw] of new FormData(e.currentTarget)) {
      const value = String(raw).trim();
      if (!value) continue;
      filters[field] =
        field === "rule"
          ? Number(value)
          : field === "start" || field === "end"
            ? dateField(raw)
            : value;
    }
    apply(filters);
  }
  return (
    <>
      <article>
        <p>
          Use exact values shown in event records. Live identity, account, IP
          and resource aliases are masked.
        </p>
        <form className="siem-filter" key={formRevision} onSubmit={submit}>
          <SearchChoices filters={form} />
          <div className="tools siem-actions">
            <button className="primary" type="submit">
              Apply filters
            </button>
            <button
              type="button"
              onClick={() => {
                apply({});
                if (location.search) navigate("/search", { replace: true });
              }}
            >
              Clear all filters
            </button>
            <button
              type="button"
              disabled={!Object.keys(result?.share || {}).length || pending}
              onClick={() => {
                setShare(
                  window.location.origin +
                    window.location.pathname +
                    "#/search?" +
                    new URLSearchParams(
                      Object.entries(result?.share || {}).map(([k, v]) => [
                        k,
                        String(v),
                      ]),
                    ),
                );
              }}
            >
              Share safe filters
            </button>
          </div>
        </form>
        {share && (
          <label>
            Shareable link
            <input readOnly value={share} onFocus={(e) => e.target.select()} />
          </label>
        )}
        <ErrorNotice error={error} />
      </article>
      <article className="records">
        <div className="tools">
          <p className="grow" role="status">
            {pending
              ? "Searching…"
              : result
                ? result.items.length +
                  (result.items.length === 1 ? " event" : " events") +
                  " on this page · " +
                  result.elapsed_ms +
                  " ms"
                : "Awaiting results"}
          </p>
          <label>
            Sort{" "}
            <select
              value={sort}
              onChange={(e) => {
                setSort(e.target.value);
                setCursors([null]);
              }}
            >
              <option value="newest">Newest first</option>
              <option value="oldest">Oldest first</option>
            </select>
          </label>
        </div>
        {result && <Evidence rows={result.items} />}
        <div className="tools siem-actions">
          <button
            disabled={pending || cursors.length < 2}
            onClick={() => setCursors(cursors.slice(0, -1))}
          >
            Previous page
          </button>
          <button
            disabled={pending || !result?.next_cursor}
            onClick={() => setCursors([...cursors, result?.next_cursor])}
          >
            Next page
          </button>
        </div>
      </article>
      <div className="charts siem-columns">
        <article>
          <h3>Saved searches</h3>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              const form = e.currentTarget;
              request("siem/searches", {
                name: new FormData(form).get("name"),
                filters: active,
              })
                .then(() => {
                  form.reset();
                  return loadPersonal();
                })
                .catch((err: Error) => setError(err.message));
            }}
          >
            <label>
              Search name <input required maxLength={80} name="name" />
            </label>
            <button>Save search</button>
          </form>
          {personal.saved.map((row: Row) => (
            <p key={row.id}>
              <button onClick={() => apply(row.filters)}>{row.name}</button>{" "}
              <button
                aria-label={"Remove " + row.name}
                onClick={() =>
                  request("siem/searches/" + row.id, {}, "DELETE")
                    .then(loadPersonal)
                    .catch((err: Error) => setError(err.message))
                }
              >
                Remove
              </button>
            </p>
          ))}
        </article>
        <article>
          <h3>Search history</h3>
          {personal.history.length === 0 && <p>No recorded filters</p>}
          {personal.history.map((row: Row) => (
            <p key={row.id}>
              <button onClick={() => apply(row.filters)}>
                {Object.keys(row.filters).join(", ")} · {timestamp(row.time)}
              </button>
            </p>
          ))}
        </article>
      </div>
    </>
  );
}

export function Investigation({
  identifier,
  request,
  role,
  owners,
  openCase,
}: {
  identifier?: string;
  request: Request;
  role: string;
  owners: Owner[];
  openCase: (id: number) => void;
}) {
  const [result, setResult] = useState<Row>();
  const [pivot, setPivot] = useState("all");
  const [range, setRange] = useState<Row>({ hours: 24 });
  const [cursor, setCursor] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [revision, refresh] = useState(0);
  useEffect(() => {
    if (!identifier) return;
    const stop = new AbortController();
    setError("");
    request(
      "siem/timeline/" + identifier,
      { pivot, ...range, cursor },
      "POST",
      stop.signal,
    )
      .then(setResult)
      .catch((err: Error) => {
        if (err.name !== "AbortError") setError(err.message);
      });
    return () => stop.abort();
  }, [identifier, pivot, range, cursor, revision]);
  if (!identifier)
    return (
      <article>
        <Link to="/search">Find an event to investigate</Link>
      </article>
    );
  return (
    <>
      <article>
        <h3>{result?.seed?.name || "Event timeline"}</h3>
        <p>
          {[
            result?.seed?.eventId,
            result?.seed?.account,
            result?.seed?.actor,
            result?.seed?.resource,
            result?.seed?.ip,
          ]
            .filter(Boolean)
            .join(" · ")}
        </p>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            const values = new FormData(e.currentTarget);
            setRange({
              hours: Number(values.get("hours")),
              start: dateField(values.get("start")),
              end: dateField(values.get("end")),
            });
            setCursor(null);
          }}
        >
          <label>
            Activity pivot{" "}
            <select
              value={pivot}
              onChange={(e) => {
                setPivot(e.target.value);
                setCursor(null);
              }}
            >
              <option value="all">All related activity</option>
              <option value="actor">IAM identity activity</option>
              <option value="resource">Resource activity</option>
              <option value="ip">Source IP activity</option>
            </select>
          </label>
          <label>
            Hours around event{" "}
            <select name="hours" defaultValue="24">
              {selectOptions(["1", "24", "168", "720"])}
            </select>
          </label>
          <label>
            From (local time) <input type="datetime-local" name="start" />
          </label>
          <label>
            To (local time) <input type="datetime-local" name="end" />
          </label>
          <button>Apply time range</button>
        </form>
        <ErrorNotice error={error} />
        {result && <Evidence rows={result.items} />}
        <div className="tools siem-actions">
          <button disabled={!cursor} onClick={() => setCursor(null)}>
            First timeline page
          </button>
          <button
            disabled={!result?.next_cursor}
            onClick={() => setCursor(result?.next_cursor)}
          >
            Next timeline page
          </button>
        </div>
      </article>
      <div className="charts siem-columns">
        <article>
          <h3>Related alerts</h3>
          {(result?.alerts || []).map((r: Row) => (
            <p key={r.id}>
              {r.severity} · {r.name} · {r.status}
            </p>
          ))}
          {!result?.alerts.length && <p>No linked alerts on this page</p>}
        </article>
        <article>
          <h3>Related incidents</h3>
          {(result?.incidents || []).map((r: Row) => (
            <p key={r.id}>
              <button onClick={() => openCase(r.id)}>Case #{r.id}</button>{" "}
              {r.title} · {r.status} ·{" "}
              {owners.find((o) => o.id === r.owner)?.name ?? "Unknown owner"}
            </p>
          ))}
          {!result?.incidents.length && <p>No linked cases on this page</p>}
        </article>
      </div>
      <article className="records">
        <h3>Investigation notes</h3>
        {role !== "viewer" && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              const target = e.currentTarget;
              request("siem/timeline/" + identifier + "/notes", {
                text: new FormData(target).get("note"),
              })
                .then(() => {
                  target.reset();
                  refresh((n) => n + 1);
                })
                .catch((err: Error) => setError(err.message));
            }}
          >
            <label>
              Investigation note{" "}
              <textarea name="note" required maxLength={1000} />
            </label>
            <button className="primary">Add investigation note</button>
          </form>
        )}
        {(result?.notes || []).map((note: Row) => (
          <p key={note.id}>
            <strong>{note.author}</strong> · {timestamp(note.time)}
            <br />
            {note.text}
          </p>
        ))}
      </article>
    </>
  );
}

export function MappingList({ mappings }: { mappings: Row[] }) {
  return mappings.length ? (
    <ul className="mapping-list">
      {mappings.map((item) => (
        <li key={item.id}>
          <a href={item.source} target="_blank" rel="noreferrer">
            {item.id} · {item.name}
          </a>
          <p>
            {item.rationale} · {item.version}
          </p>
        </li>
      ))}
    </ul>
  ) : (
    <p>Unmapped</p>
  );
}

export function Coverage({ request }: { request: Request }) {
  const [data, setData] = useState<Row>();
  const [error, setError] = useState("");
  const [mappedOnly, setMappedOnly] = useState(false);
  useEffect(() => {
    request("siem/coverage")
      .then(setData)
      .catch((err: Error) => setError(err.message));
  }, []);
  return (
    <article>
      <ErrorNotice error={error} />
      {data && (
        <>
          <p>
            {data.mapped} of {data.total} CloudWatchtower rules mapped ·{" "}
            <a href={data.source}>{data.version}</a>
          </p>
          <label>
            <input
              type="checkbox"
              checked={mappedOnly}
              onChange={(event) => setMappedOnly(event.target.checked)}
            />{" "}
            Show mapped rules only
          </label>
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  <th>Rule</th>
                  <th>State</th>
                  <th>ATT&amp;CK mapping</th>
                </tr>
              </thead>
              <tbody>
                {data.rules
                  .filter((r: Row) => !mappedOnly || r.mappings.length)
                  .map((r: Row) => (
                    <tr key={r.group + r.code}>
                      <td>
                        {r.group} · {r.name}
                      </td>
                      <td>{r.enabled ? "Enabled" : "Disabled"}</td>
                      <td>
                        <MappingList mappings={r.mappings} />
                      </td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </article>
  );
}

export function Correlations({
  request,
  role,
  owners,
  openCase,
}: {
  request: Request;
  role: string;
  owners: Owner[];
  openCase: (id: number) => void;
}) {
  const [signals, setSignals] = useState<Row>();
  const [rules, setRules] = useState<Row[]>([]);
  const [detail, setDetail] = useState<Row>();
  const [offset, setOffset] = useState(0);
  const [error, setError] = useState("");
  const [progress, setProgress] = useState("");
  const [replay, setReplay] = useState(false);
  const fail = (err: Error) => setError(err.message);
  const load = () =>
    request("siem/correlations?offset=" + offset).then(setSignals);
  const read = (id: number) =>
    request("siem/correlations/" + id).then(setDetail);
  const loadRules = () => request("siem/correlations/rules").then(setRules);
  useEffect(() => {
    load().catch(fail);
  }, [offset]);
  useEffect(() => {
    if (role === "admin") loadRules().catch(fail);
  }, [role]);
  const endpoint = detail ? "siem/correlations/" + detail.id : "";
  return (
    <>
      <ErrorNotice error={error} />
      {role === "admin" && (
        <article>
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              setReplay(true);
              setError("");
              const hours = Number(new FormData(e.currentTarget).get("hours"));
              try {
                let after = 0;
                let until: string | undefined;
                let processed = 0;
                do {
                  const result = await request("siem/correlations/replay", {
                    hours,
                    after,
                    until,
                  });
                  after = result.after;
                  until = result.until;
                  processed += result.processed;
                  setProgress(processed + " events reviewed");
                } while (after);
                await load();
              } catch (err: any) {
                setError(err.message);
              } finally {
                setReplay(false);
              }
            }}
          >
            <label>
              Replay window{" "}
              <select name="hours" defaultValue="24">
                {selectOptions(["24", "168", "720"])}
              </select>{" "}
              hours
            </label>
            <button disabled={replay}>
              {replay ? "Reviewing events…" : "Replay correlation rules"}
            </button>
            <span role="status">{progress}</span>
          </form>
          <details>
            <summary>Correlation rule settings</summary>
            {rules.map((rule) => (
              <form
                key={rule.code}
                onSubmit={(e) => {
                  e.preventDefault();
                  const values = new FormData(e.currentTarget);
                  request(
                    "siem/correlations/rules/" + rule.code,
                    {
                      threshold: Number(values.get("threshold")),
                      window: Number(values.get("window")),
                      enabled: values.has("enabled"),
                    },
                    "PATCH",
                  )
                    .then(loadRules)
                    .catch(fail);
                }}
              >
                <strong>{rule.name}</strong>
                <label>
                  Window (seconds){" "}
                  <input
                    name="window"
                    type="number"
                    required
                    min={30}
                    max={86400}
                    defaultValue={rule.window}
                  />
                </label>
                <label>
                  Threshold{" "}
                  <input
                    name="threshold"
                    type="number"
                    required
                    min={1}
                    max={50}
                    defaultValue={rule.threshold}
                  />
                </label>
                <label>
                  <input
                    name="enabled"
                    type="checkbox"
                    defaultChecked={rule.enabled}
                  />{" "}
                  Enabled
                </label>
                <button>Save rule</button>
              </form>
            ))}
          </details>
        </article>
      )}
      <article className="records">
        <h3>Correlated activity</h3>
        <div className="scroll">
          <table>
            <thead>
              <tr>
                <th>Scenario</th>
                <th>Severity</th>
                <th>Status</th>
                <th>Last observed</th>
              </tr>
            </thead>
            <tbody>
              {(signals?.items || []).map((row: Row) => (
                <tr key={row.id}>
                  <td>
                    <button onClick={() => read(row.id).catch(fail)}>
                      {row.name} #{row.id}
                    </button>
                  </td>
                  <td>{row.severity}</td>
                  <td>{row.status}</td>
                  <td>{timestamp(row.last)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {signals && !signals.items.length && (
          <p>No correlations in this mode</p>
        )}
        <div className="tools siem-actions">
          <button disabled={!offset} onClick={() => setOffset(offset - 30)}>
            Previous correlations
          </button>
          <button
            disabled={!signals?.more}
            onClick={() => setOffset(offset + 30)}
          >
            Next correlations
          </button>
        </div>
      </article>
      {detail && (
        <article className="records" key={detail.id}>
          <h3>
            {detail.name} #{detail.id}
          </h3>
          <p>
            {timestamp(detail.first)} → {timestamp(detail.last)} · AWS account
            alias {detail.account}
          </p>
          <p>{detail.explanation}</p>
          <p>{detail.investigate}</p>
          <p>{[...detail.identities, ...detail.resources].join(" · ")}</p>
          <MappingList mappings={detail.mappings} />
          {role !== "viewer" && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                request(
                  endpoint,
                  { status: new FormData(e.currentTarget).get("status") },
                  "PATCH",
                )
                  .then(() => read(detail.id))
                  .then(load)
                  .catch(fail);
              }}
            >
              <label>
                Disposition{" "}
                <select name="status" defaultValue={detail.status}>
                  {selectOptions([
                    "Open",
                    "Investigating",
                    "Resolved",
                    "False Positive",
                  ])}
                </select>
              </label>
              <button>Save disposition</button>
            </form>
          )}
          {detail.incident ? (
            <button onClick={() => openCase(detail.incident)}>
              Open case #{detail.incident}
            </button>
          ) : (
            role !== "viewer" && (
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  const values = new FormData(e.currentTarget);
                  request(endpoint + "/incident", {
                    title: values.get("title"),
                    owner: Number(values.get("owner")),
                    incident: values.get("incident")
                      ? Number(values.get("incident"))
                      : undefined,
                  })
                    .then(() => read(detail.id))
                    .catch(fail);
                }}
              >
                <label>
                  Incident title{" "}
                  <input
                    name="title"
                    required
                    defaultValue={detail.name}
                    maxLength={120}
                  />
                </label>
                <label>
                  Case owner{" "}
                  <select name="owner">
                    {owners.map((owner) => (
                      <option key={owner.id} value={owner.id}>
                        {owner.name}
                      </option>
                    ))}
                  </select>
                </label>
                <label>
                  Existing case ID (optional){" "}
                  <input name="incident" type="number" min={1} />
                </label>
                <button className="primary">Link or open case</button>
              </form>
            )
          )}
          <h3>Evidence timeline</h3>
          <p>
            {detail.evidence.length} of {detail.event_count} related events
          </p>
          {(detail.alerts || []).map((alert: Row) => (
            <p key={alert.id}>
              Alert #{alert.id} · {alert.severity} · {alert.name}
            </p>
          ))}
          <Evidence rows={detail.evidence} />
        </article>
      )}
    </>
  );
}

export function ReportQueue({
  request,
  kinds,
}: {
  request: Request;
  kinds: string[];
}) {
  const [jobs, setJobs] = useState<Row[]>([]);
  const [error, setError] = useState("");
  const read = () =>
    request("exports")
      .then(setJobs)
      .catch((err: Error) => setError(err.message));
  useEffect(() => {
    read();
    const id = setInterval(read, 2400);
    return () => clearInterval(id);
  }, []);
  return (
    <article className="records">
      <h3>Background exports</h3>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          const values = new FormData(e.currentTarget);
          request("exports", {
            kind: values.get("kind"),
            format: values.get("format"),
            incident: values.get("incident")
              ? Number(values.get("incident"))
              : undefined,
          })
            .then(() => {
              setError("");
              return read();
            })
            .catch((error: Error) => setError(error.message));
        }}
      >
        <label>
          Queued report{" "}
          <select name="kind" defaultValue="Weekly">
            {selectOptions(kinds)}
          </select>
        </label>
        <label>
          Export format{" "}
          <select name="format">{selectOptions(["csv", "pdf", "json"])}</select>
        </label>
        <label>
          Incident ID (optional) <input name="incident" type="number" min={1} />
        </label>
        <button className="primary">Queue report</button>
      </form>
      <ErrorNotice error={error} />
      <div className="scroll">
        <table>
          <thead>
            <tr>
              <th>Export</th>
              <th>Status</th>
              <th>Rows generated</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            {jobs.map((job) => (
              <tr key={job.id}>
                <td>
                  {job.kind} · {job.format.toUpperCase()} · #{job.id}
                </td>
                <td>{job.status}</td>
                <td>{job.done}</td>
                <td>
                  {job.status === "Completed" && (
                    <a href={"/api/exports/" + job.id + "/download"}>
                      Download file
                    </a>
                  )}
                  {["Queued", "Running"].includes(job.status) && (
                    <button
                      onClick={() =>
                        request("exports/" + job.id + "/cancel", {})
                          .then(read)
                          .catch((err: Error) => setError(err.message))
                      }
                    >
                      Cancel export
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </article>
  );
}

export function AuditCheckpoints({ request }: { request: Request }) {
  const [data, setData] = useState<Row>();
  const [error, setError] = useState("");
  const read = () => request("integrity/checkpoints").then(setData);
  useEffect(() => {
    read().catch((err: Error) => setError(err.message));
  }, []);
  return (
    <article className="records">
      <h3>Independent audit checkpoints</h3>
      <p role="status">
        {data?.health.state || "Unknown"} ·{" "}
        {data?.health.message || "Waiting for verification"}
      </p>
      <button
        onClick={() =>
          request("integrity/checkpoints", {})
            .then(read)
            .catch((err: Error) => setError(err.message))
        }
      >
        Verify and store checkpoint
      </button>
      <ErrorNotice error={error} />
      {(data?.history || []).map((row: Row, i: number) => (
        <p key={i}>
          {timestamp(row.time)} · {row.state} · {row.message}
        </p>
      ))}
    </article>
  );
}
