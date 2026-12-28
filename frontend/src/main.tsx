import React, { useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import { HashRouter, NavLink, useLocation, Link } from "react-router-dom";
import {
  ShieldCheck,
  LayoutDashboard,
  Activity,
  TriangleAlert,
  FolderOpen,
  Users,
  Cloud,
  ChartColumn,
  ScanLine,
  Layers,
  FileText,
  History,
  Settings,
  Bell,
  Moon,
  Sun,
  PanelLeft,
  LogOut,
  RefreshCw,
  Search,
  X,
} from "lucide-react";
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
  PieChart,
  Pie,
  Cell,
} from "recharts";
import "./style.css";
import { HealthPanel, UserManagement, type Health } from "./system";
import { InvestigationAssistant } from "./ai";
import {
  AuditCheckpoints,
  Correlations,
  Coverage,
  EventSearch,
  Investigation,
  MappingList,
  ReportQueue,
} from "./siem";

type Row = Record<string, any>;
const routes = [
  "overview",
  "events",
  "findings",
  "incidents",
  "iam",
  "cloudtrail",
  "analytics",
  "detections",
  "wazuh",
  "reports",
  "audit",
  "settings",
  "posture",
  "system",
  "search",
  "correlations",
  "coverage",
  "investigation",
  "notifications",
];
const names = [
  "Overview",
  "Live Events",
  "Security Findings",
  "Incidents",
  "IAM Activity",
  "CloudTrail",
  "Threat Analytics",
  "Detection Rules",
  "Wazuh Integration",
  "Reports",
  "Audit History",
  "Settings",
  "Security Posture",
  "System Health",
  "Event Search",
  "Correlations",
  "ATT&CK Coverage",
  "Investigation",
  "Notifications",
];
const icons = [
  LayoutDashboard,
  Activity,
  TriangleAlert,
  FolderOpen,
  Users,
  Cloud,
  ChartColumn,
  ScanLine,
  Layers,
  FileText,
  History,
  Settings,
  ShieldCheck,
  Activity,
  Search,
  Layers,
  ScanLine,
  History,
  Bell,
];
const colors: Row = {
  Critical: "#f36978",
  High: "#ffad55",
  Medium: "#ffd66b",
  Low: "#649eff",
  Informational: "#9c92fc",
};
function linked(f: Row, e: Row) {
  return f.evidenceKeys
    ? f.evidenceKeys.some(
        (a: Row) =>
          a.account === e.account &&
          a.region === e.region &&
          a.eventId === e.eventId,
      )
    : f.evidence.includes(e.eventId);
}
function Chart({
  rows,
  field,
  title,
  onSelect,
}: {
  rows: { name: string; value: number }[];
  field: string;
  title: string;
  onSelect?: (value: string) => void;
}) {
  const data =
    field === "time" ? rows : [...rows].sort((a, b) => b.value - a.value);
  return (
    <article>
      <h3>{title}</h3>
      {!data.length ? (
        <p>No matching records</p>
      ) : field === "time" ? (
        <ResponsiveContainer width="100%" height={206}>
          <AreaChart data={data} margin={{ left: -24, right: 16, top: 10 }}>
            <CartesianGrid vertical={false} stroke="var(--line)" />
            <XAxis
              dataKey="name"
              tickFormatter={(x) => x.slice(-2) + ":00"}
              tick={{ fill: "var(--muted)" }}
              tickLine={false}
              axisLine={false}
              minTickGap={20}
            />
            <YAxis
              axisLine={false}
              tickLine={false}
              tick={{ fill: "var(--muted)" }}
            />
            <Tooltip contentStyle={{ background: "var(--card)" }} />
            <Area
              type="linear"
              strokeWidth={2.5}
              dataKey="value"
              stroke="#599dff"
              fill="#4285ef"
              fillOpacity={0.14}
              isAnimationActive={false}
            />
          </AreaChart>
        </ResponsiveContainer>
      ) : field === "severity" ? (
        <div className="severity-chart">
          <PieChart width={165} height={190}>
            <Pie
              data={data}
              dataKey="value"
              innerRadius={54}
              outerRadius={76}
              paddingAngle={3}
              stroke="none"
              isAnimationActive={false}
            >
              {data.map((x) => (
                <Cell key={x.name} fill={colors[x.name]} />
              ))}
            </Pie>
            <text
              x="50%"
              y="53%"
              textAnchor="middle"
              fill="currentColor"
              fontSize={24}
            >
              {rows.reduce((total, row) => total + row.value, 0)}
            </text>
          </PieChart>
          <div>
            {data.map((x) => (
              <p key={x.name}>
                <span style={{ color: colors[x.name] }}>● </span>
                {x.name}　<b>{x.value}</b>
              </p>
            ))}
          </div>
        </div>
      ) : (
        data.slice(0, 6).map((x) => {
          const content = (
            <>
              {x.name} <b>{x.value}</b>
              <span style={{ width: (100 * x.value) / data[0].value + "%" }} />
            </>
          );
          return onSelect ? (
            <button
              key={x.name}
              type="button"
              className="bar chart-choice"
              onClick={() => onSelect(x.name)}
            >
              {content}
            </button>
          ) : (
            <div key={x.name} className="bar">
              {content}
            </div>
          );
        })
      )}
    </article>
  );
}
async function api(
  path: string,
  body?: Row,
  method = "POST",
  signal?: AbortSignal,
) {
  const r = await fetch("/api/" + path, {
    signal,
    ...(body
      ? {
          method,
          headers: { "Content-Type": "application/json", "X-Tower": "1" },
          body: JSON.stringify(body),
        }
      : {}),
  });
  if (!r.ok) throw Error((await r.json()).detail || "Unavailable");
  return path.startsWith("reports/") ? r.blob() : r.json();
}
const fields: Row = {
  events: [
    "time",
    "name",
    "source",
    "actor",
    "region",
    "ip",
    "outcome",
    "severity",
  ],
  findings: [
    "severity",
    "name",
    "status",
    "evidenceCount",
    "resource",
    "outcome",
    "time",
  ],
  incidents: ["id", "title", "status", "owner", "time"],
  posture: ["name", "type", "region", "resource", "status", "reason"],
  inventory: ["type", "region", "resource"],
  detections: ["code", "name", "severity", "description", "enabled"],
  audit: ["time", "user", "action"],
  reports: ["kind", "format", "time"],
  notifications: ["finding", "status", "time"],
};
function App() {
  useEffect(() => {
    const media = window.matchMedia("(max-width: 899px)");
    const adapt = (event: MediaQueryListEvent) => F(event.matches);
    media.addEventListener("change", adapt);
    return () => media.removeEventListener("change", adapt);
  }, []);
  const [wazuh, W] = useState("Unverified");
  const route = useLocation();
  const [path, investigationId] = route.pathname.slice(1).split("/");
  const page = path || "overview";
  const [s, S] = useState<Row>(),
    [d, D] = useState<Row>(),
    [options, setOptions] = useState<Row>(),
    [localPosture, setLocalPosture] = useState<Row>(),
    [records, setRecords] = useState<{
      kind: string;
      total: number;
      items: Row[];
    }>(),
    [health, setHealth] = useState<Health>(),
    [federated, setFederated] = useState(false),
    [integrity, setIntegrity] = useState<Row>(),
    [revision, increment] = useState(0),
    [error, E] = useState(
      new URLSearchParams(location.search).has("signin")
        ? "Federated sign-in failed."
        : "",
    ),
    [loading, L] = useState(true),
    [light, T] = useState(localStorage.getItem("tower-theme") === "light"),
    [fold, F] = useState(innerWidth < 900),
    [query, Q] = useState(""),
    [filter, H] = useState(""),
    [offset, O] = useState(0),
    [sort, B] = useState(""),
    [reverse, V] = useState(false),
    [detail, A] = useState<Row>(),
    [hours, R] = useState(168),
    [region, chooseRegion] = useState(""),
    [source, chooseSource] = useState(""),
    [inventoryTab, showInventory] = useState(false),
    [running, setRunning] = useState("");
  const detailRequest = useRef(0);
  const key =
    page === "posture" && inventoryTab
      ? "inventory"
      : ["iam", "cloudtrail"].includes(page)
        ? "events"
        : page;
  const serverRows =
    !!fields[key] &&
    !["posture", "inventory"].includes(key) &&
    (key !== "audit" || s?.role === "admin");
  const dashboardPage = ["overview", "analytics"].includes(page);
  const rangeFilters = { hours: String(hours), region, source };
  const viewFilters = new URLSearchParams(rangeFilters).toString();
  const listQuery = new URLSearchParams({
    offset: String(offset),
    limit: "12",
    q: query,
    value: filter,
    sort: sort || "time",
    desc: String(!sort || reverse),
    ...(["events", "findings", "incidents"].includes(key) ? rangeFilters : {}),
    ...(page === "iam" || page === "cloudtrail"
      ? { source: page + ".amazonaws.com" }
      : {}),
  }).toString();
  async function refresh() {
    try {
      S(await api("settings"));
      increment((n) => n + 1);
    } catch (e: any) {
      if (e.message === "Sign in required") {
        S(undefined);
        D(undefined);
        setRecords(undefined);
        setLocalPosture(undefined);
        setOptions(undefined);
      } else E(e.message);
    } finally {
      L(false);
    }
  }
  useEffect(() => {
    refresh();
    api("auth/options")
      .then((result) => setFederated(result.oidc))
      .catch(() => {});
    const id = setInterval(refresh, 60000);
    return () => clearInterval(id);
  }, []);
  useEffect(() => {
    detailRequest.current++;
    Q("");
    H("");
    O(0);
    B("");
    A(undefined);
    if (innerWidth < 900) F(true);
  }, [page]);
  useEffect(() => {
    if (!s || !dashboardPage) return;
    const controller = new AbortController();
    api(
      "dashboard/overview?" + viewFilters,
      undefined,
      "GET",
      controller.signal,
    )
      .then((data) => {
        D(data);
        setOptions(data.options);
      })
      .catch((e: Error) => {
        if (e.name !== "AbortError") E(e.message);
      });
    return () => controller.abort();
  }, [!!s, dashboardPage, viewFilters, revision]);
  useEffect(() => {
    if (!s || dashboardPage || !["events", "findings"].includes(key)) return;
    const controller = new AbortController();
    api("dashboard/options", undefined, "GET", controller.signal)
      .then(setOptions)
      .catch((e: Error) => {
        if (e.name !== "AbortError") E(e.message);
      });
    return () => controller.abort();
  }, [!!s, dashboardPage, key, revision]);
  useEffect(() => {
    if (!s || !serverRows) return;
    const controller = new AbortController();
    const timer = setTimeout(
      () => {
        api(key + "?" + listQuery, undefined, "GET", controller.signal)
          .then((data) => setRecords({ kind: key, ...data }))
          .catch((e: Error) => {
            if (e.name !== "AbortError") E(e.message);
          });
      },
      query ? 120 : 0,
    );
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [!!s, serverRows, key, listQuery, revision]);
  useEffect(() => {
    if (!s || !["posture", "system"].includes(page)) return;
    const controller = new AbortController();
    api(
      page === "posture" ? "posture" : "system/health",
      undefined,
      "GET",
      controller.signal,
    )
      .then(page === "posture" ? setLocalPosture : setHealth)
      .catch((e: Error) => {
        if (e.name !== "AbortError") E(e.message);
      });
    return () => controller.abort();
  }, [!!s, page, revision]);
  async function openRecord(kind: string, row: Row) {
    const serial = ++detailRequest.current;
    try {
      const data = ["posture", "inventory"].includes(kind)
        ? row
        : await api(kind + "/" + row.id + "?links=true");
      if (serial === detailRequest.current) {
        E("");
        A({ k: kind, r: data });
      }
    } catch (e: any) {
      if (serial === detailRequest.current) E(e.message);
    }
  }
  async function act(path: string, body: Row = {}, method = "POST") {
    const job = ["aws/sync", "aws/posture"].includes(path);
    if (job) setRunning(path);
    try {
      const res = await api(path, body, method);
      if (res instanceof Blob) {
        const a = document.createElement("a");
        a.href = URL.createObjectURL(res);
        a.download =
          "CloudWatchtower-" +
          s?.mode +
          "-" +
          path.split("=")[1].split("&")[0] +
          "." +
          path.split("=").pop();
        a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 1000);
      }
      E("");
      await refresh();
      A(undefined);
    } catch (e: any) {
      E(e.message);
    } finally {
      if (job) setRunning("");
    }
  }
  if (!s)
    return (
      <main className="login">
        <article>
          <ShieldCheck size={36} color="#599dff" />
          <h1>CloudWatchtower</h1>
          <p>AWS Cloud Security Monitoring & Threat Detection</p>
          {loading ? (
            "Connecting…"
          ) : (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                act("login", Object.fromEntries(new FormData(e.currentTarget)));
              }}
            >
              <label>
                Username
                <input required name="username" autoComplete="username" />
              </label>
              <label>
                Password
                <input
                  required
                  name="password"
                  type="password"
                  autoComplete="current-password"
                />
              </label>
              <button className="primary">Sign in</button>
            </form>
          )}
          {federated && (
            <button
              onClick={async () => {
                try {
                  const result = await api("oidc/start", {});
                  location.assign(result.url);
                } catch (e: any) {
                  E(e.message);
                }
              }}
            >
              Sign in with identity provider
            </button>
          )}
          <p role="alert">{error}</p>
        </article>
      </main>
    );
  const collectionStatus =
    s.mode === "demo"
      ? "Synthetic fixture"
      : running === "aws/sync" || s.collecting
        ? "Collecting"
        : s.latest[0]?.status || "Awaiting collection";
  const posture = page === "posture" ? localPosture : d?.posture;
  const regionOptions: { name: string }[] = options?.regions || [];
  const sourceOptions: { name: string }[] = options?.sources || [];
  const counts = d?.metrics || {};
  const metrics = [
    ["Total events", counts.events],
    ["API failures", counts.failures],
    ["Open findings", counts.opened],
    ["Active incidents", counts.incidents],
    ["Critical findings", counts.critical],
    ["High severity", counts.high],
    ["Unique actors", counts.actors],
    ["AWS services", counts.services],
  ];
  function table(k: string, rows: Row[], small = false, total?: number) {
    const cols = fields[k];
    const paged = total !== undefined;
    const list = paged
      ? rows
      : small
        ? rows.slice(0, 5)
        : rows.filter(
            (r) =>
              JSON.stringify(r).toLowerCase().includes(query.toLowerCase()) &&
              (!filter || Object.values(r).includes(filter)),
          );
    if (sort && !small && !paged)
      list.sort(
        (a, b) =>
          String(a[sort]).localeCompare(String(b[sort]), undefined, {
            numeric: true,
          }) * (reverse ? -1 : 1),
      );
    return (
      <article className="records">
        {small ? (
          <h3>
            {k === "findings" ? "Recent suspicious activity" : "Recent events"}{" "}
            <Link to={"/" + k}>View all →</Link>
          </h3>
        ) : (
          <div className="tools">
            <Search size={17} />
            <input
              placeholder="Search records"
              aria-label="Search records"
              value={query}
              onChange={(e) => {
                Q(e.target.value);
                O(0);
              }}
            />
            <select
              aria-label="Filter"
              value={filter}
              onChange={(e) => {
                H(e.target.value);
                O(0);
              }}
            >
              <option value="">All values</option>
              {[
                ...new Set(
                  rows
                    .flatMap((x) => [
                      x.outcome,
                      x.status,
                      x.severity,
                      x.source,
                      x.type,
                      x.region,
                    ])
                    .concat(
                      k === "events"
                        ? [
                            "Recorded failure",
                            "No recorded API error",
                            ...Object.keys(colors),
                          ]
                        : k === "findings"
                          ? [
                              "New",
                              "Investigating",
                              "Confirmed",
                              "Benign",
                              "False positive",
                              "Resolved",
                              ...Object.keys(colors),
                            ]
                          : k === "incidents"
                            ? [
                                "Open",
                                "Investigating",
                                "Resolved",
                                "False Positive",
                                "Reopened",
                              ]
                            : [],
                    )
                    .filter(Boolean),
                ),
              ].map((x) => (
                <option key={x}>{x}</option>
              ))}
            </select>
            <span>{total ?? list.length} records</span>
          </div>
        )}
        <div className="scroll">
          <table>
            <thead>
              <tr>
                {cols.map((c: string) => (
                  <th key={c}>
                    {small ? (
                      c
                    ) : (
                      <button
                        onClick={() => {
                          B(c);
                          V(c === sort && !reverse);
                          O(0);
                        }}
                      >
                        {c}
                        {sort === c ? (reverse ? " ↓" : " ↑") : ""}
                      </button>
                    )}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {list
                .slice(
                  paged || small ? 0 : offset,
                  paged ? undefined : small ? 5 : offset + 12,
                )
                .map((r) => (
                  <tr
                    key={r.id}
                    tabIndex={0}
                    onClick={() => openRecord(k, r)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") openRecord(k, r);
                    }}
                  >
                    {cols.map((c: string) => (
                      <td key={c}>
                        {c === "severity" && r[c] ? (
                          <strong
                            style={{
                              color: light ? "#16243b" : colors[r[c]],
                              background: colors[r[c]] + (light ? "99" : "20"),
                            }}
                          >
                            {r[c]}
                          </strong>
                        ) : c === "time" ? (
                          r.time.slice(5, 19).replace("T", " ") + " UTC"
                        ) : (
                          String(r[c] ?? "—")
                        )}
                      </td>
                    ))}
                  </tr>
                ))}
            </tbody>
          </table>
        </div>
        {!list.length && <p>No matching records</p>}
        {!small && (
          <footer>
            <button disabled={!offset} onClick={() => O(offset - 12)}>
              Previous
            </button>
            {1 + offset / 12}
            <button
              disabled={offset + 12 >= (total ?? list.length)}
              onClick={() => O(offset + 12)}
            >
              Next
            </button>
          </footer>
        )}
      </article>
    );
  }
  const r = detail?.r,
    k = detail?.k;
  const related: Row[] = r?.links?.findings || [];
  const owners = (
    <select name="owner" aria-label="Owner" defaultValue={r?.owner}>
      {s.owners.map((o: Row) => (
        <option key={o.id} value={o.id}>
          {o.name}
        </option>
      ))}
    </select>
  );
  return (
    <div className={(light ? "light " : "") + (fold ? "fold" : "")}>
      <aside>
        <div className="brand">
          <ShieldCheck color="#68afff" />
          CloudWatchtower
        </div>
        {routes.slice(0, -1).map((x, i) => {
          if (x === "audit" && s.role !== "admin") return null;
          const Icon = icons[i];
          return (
            <React.Fragment key={x}>
              {[0, 4, 8].includes(i) && (
                <small>
                  {i === 0
                    ? "Operations"
                    : i === 4
                      ? "Monitoring"
                      : "Workspace"}
                </small>
              )}
              <NavLink end to={i ? "/" + x : "/"}>
                <Icon size={17} />
                {names[i]}
              </NavLink>
            </React.Fragment>
          );
        })}
      </aside>
      <main>
        <header>
          <button
            aria-label="Menu"
            aria-expanded={!fold}
            onClick={() => F(!fold)}
          >
            <PanelLeft />
          </button>
          <strong className={"mode-badge " + s.mode}>
            {s.mode === "demo" ? "DEMO MODE" : "LIVE AWS MODE"}
          </strong>
          <span>{s.regions.join(", ")}</span>
          <div className="grow" />
          <span>{collectionStatus}</span>
          <Link aria-label="Inbox" to="/notifications">
            <Bell size={19} />
          </Link>
          <button
            aria-label="Theme"
            onClick={() => {
              localStorage.setItem("tower-theme", light ? "dark" : "light");
              T(!light);
            }}
          >
            {light ? <Moon /> : <Sun />}
          </button>
          <span>{s.user}</span>
          <button aria-label="Sign out" onClick={() => act("logout")}>
            <LogOut />
          </button>
        </header>
        <section>
          {error && <p role="alert">{error}</p>}
          <div className="tools">
            <div className="grow">
              <h1>{names[routes.indexOf(page)] || "Page unavailable"}</h1>
              <p>
                {s.mode === "demo"
                  ? "Simulated AWS data"
                  : s.lastSuccess
                    ? "Last successful sync " +
                      s.lastSuccess.slice(0, 19).replace("T", " ") +
                      " UTC"
                    : "No successful sync"}
              </p>
            </div>
            {[
              "overview",
              "analytics",
              "events",
              "incidents",
              "findings",
              "iam",
              "cloudtrail",
            ].includes(page) && (
              <select
                aria-label="Range"
                value={hours}
                onChange={(e) => {
                  R(+e.target.value);
                  O(0);
                }}
              >
                {[1, 24, 168, 720].map((h) => (
                  <option key={h} value={h}>
                    Last {h} hours
                  </option>
                ))}
              </select>
            )}
            <button aria-label="Refresh" onClick={refresh}>
              <RefreshCw size={16} />
            </button>
          </div>
          {[
            "overview",
            "analytics",
            "events",
            "findings",
            "iam",
            "cloudtrail",
          ].includes(page) && (
            <div className="tools overview-filters">
              <label>
                AWS region
                <select
                  value={region}
                  onChange={(e) => {
                    chooseRegion(e.target.value);
                    O(0);
                  }}
                >
                  <option value="">All regions</option>
                  {regionOptions.map(({ name }) => (
                    <option key={name}>{name}</option>
                  ))}
                </select>
              </label>
              <label>
                Event source
                <select
                  value={source}
                  onChange={(e) => {
                    chooseSource(e.target.value);
                    O(0);
                  }}
                >
                  <option value="">All sources</option>
                  {sourceOptions.map(({ name }) => (
                    <option key={name}>{name}</option>
                  ))}
                </select>
              </label>
            </div>
          )}
          {dashboardPage && d && posture && (
            <>
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
                {metrics.map(([a, b], i) => (
                  <article key={a} className="metric">
                    {a}
                    <b
                      style={{
                        color:
                          i === 4 ? "#f36978" : i === 5 ? "#f79e45" : undefined,
                      }}
                    >
                      {b}
                    </b>
                  </article>
                ))}
              </div>
              {page === "overview" && (
                <div className="charts">
                  <article>
                    <h3>Security posture</h3>
                    <p className="posture-value">
                      {posture.score == null ? "Unknown" : posture.score + "%"}
                    </p>
                    <p>
                      {posture.counts.Pass} passed · {posture.counts.Fail}{" "}
                      failed · {posture.counts.Unknown} unknown
                    </p>
                    <Link to="/posture" onClick={() => showInventory(false)}>
                      Review checks →
                    </Link>
                  </article>
                  <article>
                    <h3>AWS resource inventory</h3>
                    <p className="posture-value">{posture.inventoryCount}</p>
                    <p>
                      {s.mode === "demo"
                        ? "Synthetic inventory"
                        : "Resources identified in the last scan"}
                    </p>
                    <Link to="/posture" onClick={() => showInventory(true)}>
                      View inventory →
                    </Link>
                  </article>
                </div>
              )}
              <div className="charts">
                <Chart
                  rows={d.charts.timeline}
                  field="time"
                  title="Event activity · UTC"
                />
                <Chart
                  rows={d.charts.severity}
                  field="severity"
                  title="Findings by severity"
                />
              </div>
              {page === "overview" ? (
                <>
                  <div className="charts">
                    <Chart
                      rows={d.charts.services}
                      field="source"
                      title="Top event sources"
                      onSelect={(value) =>
                        chooseSource(source === value ? "" : value)
                      }
                    />
                    <Chart
                      rows={d.charts.regions}
                      field="region"
                      title="Events by AWS region"
                      onSelect={(value) =>
                        chooseRegion(region === value ? "" : value)
                      }
                    />
                  </div>
                  {table("findings", d.recent.findings, true)}
                  {table("events", d.recent.events, true)}
                  <article className="mt-4">
                    <h3>Collection health</h3>
                    <p>
                      {collectionStatus} ·{" "}
                      {s.autoPoll
                        ? "Polling every " + s.interval + " seconds"
                        : "On-demand collection"}
                    </p>
                    {s.regional.map((r: Row) => (
                      <p key={r.region}>
                        {r.region} · {r.latest?.status || "Awaiting collection"}
                        {r.lastSuccess &&
                          " · " +
                            r.lastSuccess.slice(0, 19).replace("T", " ") +
                            " UTC"}
                      </p>
                    ))}
                    {d.enabledRules} of {d.rules} rules enabled
                  </article>
                </>
              ) : (
                <div className="charts">
                  {[
                    ["services", "source", "Services"],
                    ["operations", "name", "Operations"],
                    ["outcomes", "outcome", "Outcomes"],
                    ["regions", "region", "Regions"],
                    ["findingTrend", "time", "Finding trend"],
                    ["iam", "time", "IAM activity"],
                  ].map(([rows, field, title]) => (
                    <Chart
                      key={String(title)}
                      rows={d.charts[rows]}
                      field={String(field)}
                      title={String(title)}
                    />
                  ))}
                </div>
              )}
            </>
          )}
          {page === "system" && <HealthPanel data={health} />}
          {page === "search" && <EventSearch request={api} />}
          {page === "coverage" && <Coverage request={api} />}
          {page === "investigation" && (
            <Investigation
              key={investigationId}
              identifier={investigationId}
              request={api}
              role={s.role}
              owners={s.owners}
              openCase={(id) => openRecord("incidents", { id })}
            />
          )}
          {page === "correlations" && (
            <Correlations
              request={api}
              role={s.role}
              owners={s.owners}
              openCase={(id) => openRecord("incidents", { id })}
            />
          )}
          {page === "reports" && (
            <ReportQueue request={api} kinds={s.reports} />
          )}
          {page === "audit" && s.role === "admin" && (
            <AuditCheckpoints request={api} />
          )}
          {page === "settings" && (
            <article>
              <h3>Local configuration</h3>
              <p>
                Profile stays on the host. Retention is advisory. Local inbox
                only.
              </p>
              <pre>{JSON.stringify(s, null, 2)}</pre>
              {s.mode === "live" && s.role === "admin" && (
                <button
                  disabled={!!running || s.collecting}
                  className="primary"
                  onClick={() => act("aws/sync")}
                >
                  {running === "aws/sync" ? "Synchronizing…" : "Sync AWS"}
                </button>
              )}
            </article>
          )}
          {page === "settings" && s.role === "admin" && (
            <UserManagement request={api} onUpdate={refresh} />
          )}
          {page === "audit" && s.role === "admin" && (
            <article>
              <button
                onClick={() =>
                  api("audit/integrity")
                    .then(setIntegrity)
                    .catch((e) => E(e.message))
                }
              >
                Verify audit integrity
              </button>
              {integrity && (
                <p role="status">
                  {integrity.valid
                    ? `${integrity.signed} verified records · ${integrity.legacy} unsigned legacy records`
                    : `Audit verification failed at record ${integrity.invalidId ?? "unknown"}`}
                </p>
              )}
            </article>
          )}
          {page === "posture" && posture && (
            <article className="posture-summary">
              <div className="tools">
                <div className="grow">
                  <h3>
                    {posture.score == null
                      ? "Score unknown"
                      : "Posture score " + posture.score + "%"}
                  </h3>
                  <p>
                    {posture.coverage == null
                      ? "Coverage unknown"
                      : posture.coverage + "% evaluation coverage"}
                    {" · "}
                    {posture.counts.Unknown} unknown
                    {" · "}
                    {posture.time
                      ? posture.time.slice(0, 19).replace("T", " ") + " UTC"
                      : s.mode === "demo"
                        ? "Synthetic fixture"
                        : "No scan recorded"}
                  </p>
                </div>
                {s.mode === "live" && s.role === "admin" && (
                  <button
                    disabled={!!running}
                    className="primary"
                    onClick={() => act("aws/posture")}
                  >
                    {running === "aws/posture"
                      ? "Scanning AWS…"
                      : "Scan AWS posture"}
                  </button>
                )}
              </div>
              <details>
                <summary>Score and coverage</summary>
                <p>
                  The score is the percentage of evaluated observations that
                  passed. Coverage is the percentage evaluated out of all
                  applicable observations, including Unknown. Both figures use
                  the latest posture assessment.
                </p>
                <p>{posture.limits}</p>
              </details>
              <div className="tools">
                {[false, true].map((show) => (
                  <button
                    key={String(show)}
                    aria-pressed={inventoryTab === show}
                    onClick={() => {
                      showInventory(show);
                      Q("");
                      H("");
                      O(0);
                      B("");
                    }}
                  >
                    {show ? "Inventory" : "Checks"}
                  </button>
                ))}
              </div>
            </article>
          )}
          {page === "wazuh" && (
            <article>
              {wazuh} · Optional Wazuh installation{" "}
              <button
                onClick={() =>
                  api("wazuh/health")
                    .then((r) => W(r.status))
                    .catch(() => W("Unavailable"))
                }
              >
                Check local port
              </button>
            </article>
          )}
          {page === "reports" && (
            <article>
              <h3>Export · daily or trailing seven days</h3>
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  act(
                    "reports/generate?" +
                      new URLSearchParams(
                        Object.fromEntries(
                          new FormData(e.currentTarget),
                        ) as any,
                      ),
                  );
                }}
              >
                <select aria-label="Report" name="kind">
                  {s.reports.map((x: string) => (
                    <option key={x}>{x}</option>
                  ))}
                </select>
                <select aria-label="Format" name="fmt">
                  <option>pdf</option>
                  <option>json</option>
                  <option>csv</option>
                </select>
                <button className="primary">Download</button>
              </form>
            </article>
          )}
          {serverRows &&
            table(
              key,
              records?.kind === key ? records.items : [],
              false,
              records?.kind === key ? records.total : 0,
            )}
          {page === "posture" &&
            posture &&
            table(
              key,
              key === "inventory" ? posture.inventory : posture.checks,
            )}
        </section>
      </main>
      {detail && (
        <dialog
          aria-labelledby="record-title"
          ref={(el) => {
            if (el && !el.open) el.showModal();
          }}
          onCancel={() => A(undefined)}
        >
          <button
            aria-label="Close"
            style={{ float: "right" }}
            onClick={() => A(undefined)}
          >
            <X />
          </button>
          <small>
            {s.mode} / {k} #{r.id}
          </small>
          <h2 id="record-title">{r.title || r.name || r.action || "Details"}</h2>
          <p>{r.description}</p>
          <p>{r.reason}</p>
          <p>{r.guidance}</p>
          <p>{r.remediation}</p>
          <p role="alert">{error}</p>
          {(k === "findings" || k === "incidents") && (
            <InvestigationAssistant key={`${s.mode}:${k}:${r.id}`}
              kind={k === "findings" ? "alert" : "incident"} target={r.id}
              request={api} close={() => A(undefined)} />
          )}
          {k === "detections" && (
            <button
              onClick={async () => {
                try {
                  const test = await api("detections/" + r.id + "/test", {});
                  A({ k, r: { ...r, syntheticMatches: test.hits } });
                } catch (e: any) {
                  E(e.message);
                }
              }}
            >
              Test with demo
            </button>
          )}
          {r.syntheticMatches && (
            <p>Synthetic matches · {r.syntheticMatches.length}</p>
          )}
          {k === "detections" && s.role === "admin" && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                act(
                  k + "/" + r.id,
                  Object.fromEntries(new FormData(e.currentTarget)),
                  "PATCH",
                );
              }}
            >
              <select
                aria-label="Rule severity"
                name="severity"
                defaultValue={r.severity}
              >
                {Object.keys(colors).map((label) => (
                  <option key={label}>{label}</option>
                ))}
              </select>
              <button className="primary">Save severity</button>
              <button
                type="button"
                onClick={() =>
                  act(k + "/" + r.id, { enabled: !r.enabled }, "PATCH")
                }
              >
                {r.enabled ? "Disable" : "Enable"}
              </button>
            </form>
          )}
          {["findings", "incidents"].includes(k) && s.role !== "viewer" && (
            <>
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  act(
                    k + "/" + r.id,
                    Object.fromEntries(new FormData(e.currentTarget)),
                    "PATCH",
                  );
                }}
              >
                <select
                  aria-label="Status"
                  name="status"
                  defaultValue={r.status}
                >
                  {(k === "incidents"
                    ? [
                        "Open",
                        "Investigating",
                        "Resolved",
                        "False Positive",
                        "Reopened",
                      ]
                    : [
                        "New",
                        "Investigating",
                        "Confirmed",
                        "Benign",
                        "False positive",
                        "Resolved",
                      ]
                  ).map((x) => (
                    <option key={x}>{x}</option>
                  ))}
                </select>
                {k === "incidents" ? (
                  owners
                ) : (
                  <input name="text" placeholder="Investigation note" />
                )}
                <button className="primary">Save</button>
              </form>
              {k === "findings" ? (
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    act("incidents", {
                      finding: r.id,
                      ...Object.fromEntries(new FormData(e.currentTarget)),
                    });
                  }}
                >
                  <input
                    required
                    name="title"
                    aria-label="Incident title"
                    defaultValue={r.name}
                  />
                  {owners}
                  <button className="primary">Create incident</button>
                </form>
              ) : (
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    act(
                      "incidents/" + r.id + "/notes",
                      Object.fromEntries(new FormData(e.currentTarget)),
                    );
                  }}
                >
                  <input
                    required
                    name="text"
                    placeholder="Note or remediation"
                  />
                  <button className="primary">Add note</button>
                </form>
              )}
            </>
          )}
          {k === "events" && (
            <Link to={"/investigation/" + r.id} onClick={() => A(undefined)}>
              Open investigation timeline
            </Link>
          )}
          {r.mappings && (
            <>
              <h3>ATT&amp;CK mapping</h3>
              <MappingList mappings={r.mappings} />
            </>
          )}
          {related.length > 0 && <h3>Linked evidence</h3>}
          {related.map((f: Row) => (
            <div key={f.id}>
              <button onClick={() => openRecord("findings", f)}>
                {f.name}
              </button>
              {(r.links?.events || [])
                .filter((x: Row) => linked(f, x))
                .map((x: Row) => (
                  <button key={x.id} onClick={() => openRecord("events", x)}>
                    {x.time.slice(11, 19)} UTC · {x.name}
                  </button>
                ))}
              {(r.links?.incidents || [])
                .filter((x: Row) => x.finding === f.id)
                .map((x: Row) => (
                  <button key={x.id} onClick={() => openRecord("incidents", x)}>
                    Case #{x.id}
                  </button>
                ))}
            </div>
          ))}
          {k === "incidents" && (
            <>
              <h3>Analyst notes</h3>
              {r.notes.length === 0 && <p>No notes recorded</p>}
              {r.notes.map((n: Row, index: number) => (
                <p key={index}>
                  <b>{n.user || "User #" + n.owner}</b> ·{" "}
                  {n.time.slice(0, 19).replace("T", " ")} UTC
                  <br />
                  {n.text}
                </p>
              ))}
              <h3>Incident history</h3>
              {r.history.map((entry: Row) => (
                <p key={entry.id}>
                  <b>{entry.user}</b> ·{" "}
                  {entry.time.slice(0, 19).replace("T", " ")} UTC
                  <br />
                  {entry.action}
                  {entry.toStatus && " · " + entry.toStatus}
                  {entry.toOwner &&
                    " · " +
                      (s.owners.find((o: Row) => o.id === entry.toOwner)
                        ?.name || "User #" + entry.toOwner)}
                </p>
              ))}
              <button
                onClick={() =>
                  act(
                    "reports/generate?kind=Incident&incident=" +
                      r.id +
                      "&fmt=pdf",
                  )
                }
              >
                Case PDF · last 7 days
              </button>
            </>
          )}
          <h3>Sanitized record</h3>
          <pre>{JSON.stringify({ ...r, links: undefined }, null, 2)}</pre>
        </dialog>
      )}
    </div>
  );
}
createRoot(document.getElementById("root")!).render(
  <HashRouter>
    <App />
  </HashRouter>,
);
