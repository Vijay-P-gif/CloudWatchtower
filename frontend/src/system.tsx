import { useEffect, useState } from "react";

type State = "Healthy" | "Degraded" | "Unknown" | "Unavailable";
export type Health = {
  mode: "demo" | "live";
  database: State;
  aws: State;
  freshness: State;
  lastSuccess?: string;
  latestEvent?: string;
  collector: {
    state: State;
    running: boolean;
    automatic: boolean;
    processed: number;
    failed: number;
    attempts: number;
  };
  detection: { state: State; enabled: number; total: number };
  regional: {
    region: string;
    state: State;
    latest?: { status: string };
    consecutiveFailures: number;
    lastSuccess?: string;
    lastRecovery?: string;
  }[];
  coverage: Record<string, number>;
  services: { name: string; status: string }[];
  audit_integrity?: { state: State; message: string };
};

function timestamp(value?: string) {
  return value ? value.slice(0, 19).replace("T", " ") + " UTC" : "Unknown";
}

function Status({ value }: { value: string }) {
  return (
    <span className="health-status" data-status={value}>
      {value}
    </span>
  );
}

export function HealthPanel({ data }: { data?: Health }) {
  if (!data) return <p role="status">Retrieving system health…</p>;
  const tiles = [
    ["Database connectivity", data.database, "Application database"],
    [
      "AWS connectivity",
      data.aws,
      data.mode === "demo" ? "Demo fixture" : "Observed CloudTrail requests",
    ],
    [
      "Collector",
      data.collector.state,
      data.collector.running
        ? "Collecting"
        : data.collector.automatic
          ? "Automatic polling"
          : "On demand",
    ],
    [
      "Detection engine",
      data.detection.state,
      `${data.detection.enabled} of ${data.detection.total} rules enabled`,
    ],
    [
      "Data freshness",
      data.freshness,
      "Last successful sync " + timestamp(data.lastSuccess),
    ],
    [
      "Monitoring mode",
      data.mode === "demo" ? "DEMO MODE" : "LIVE AWS MODE",
      "Latest event " + timestamp(data.latestEvent),
    ],
  ];
  return (
    <>
      <div className="health-grid">
        {tiles.map(([title, status, details]) => (
          <article key={title}>
            <h3>{title}</h3>
            <Status value={status} />
            <p>{details}</p>
          </article>
        ))}
      </div>
      <div className="health-grid">
        <article className="metric">
          Events processed<b>{data.collector.processed}</b>
        </article>
        <article className="metric">
          Failed collection attempts<b>{data.collector.failed}</b>
        </article>
        <article className="metric">
          Collection attempts<b>{data.collector.attempts}</b>
        </article>
      </div>
      <article className="records">
        <h3>Audit integrity</h3>
        <Status value={data.audit_integrity?.state || "Unknown"} />
        <p>
          {data.audit_integrity?.message ||
            "Waiting for checkpoint verification"}
        </p>
      </article>
      <article className="records">
        <h3>Regional collection</h3>
        {data.regional.length ? (
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  {[
                    "Region",
                    "Health",
                    "Last result",
                    "Consecutive failures",
                    "Last successful sync",
                    "Last recovery",
                  ].map((value) => (
                    <th key={value}>{value}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {data.regional.map((row) => (
                  <tr key={row.region}>
                    <td>{row.region}</td>
                    <td>
                      <Status value={row.state} />
                    </td>
                    <td>{row.latest?.status || "Awaiting collection"}</td>
                    <td>{row.consecutiveFailures}</td>
                    <td>{timestamp(row.lastSuccess)}</td>
                    <td>{timestamp(row.lastRecovery)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p>Regional connectivity is Unknown in DEMO MODE.</p>
        )}
      </article>
      <article className="records">
        <h3>AWS service coverage</h3>
        <p>
          {Object.entries(data.coverage)
            .map(([status, count]) => `${count} ${status.toLowerCase()}`)
            .join(" · ")}
        </p>
        <div className="coverage-list">
          {data.services.map((service) => (
            <p key={service.name}>
              {service.name} <Status value={service.status} />
            </p>
          ))}
        </div>
      </article>
    </>
  );
}

type LocalUser = {
  id: number;
  username: string;
  role: string;
  active: boolean;
  local: boolean;
};

export function UserManagement({
  request,
  onUpdate,
}: {
  request: (
    path: string,
    body?: Record<string, unknown>,
    method?: string,
  ) => Promise<any>;
  onUpdate: () => void;
}) {
  const [users, setUsers] = useState<LocalUser[]>([]);
  const [error, setError] = useState("");
  const read = () =>
    request("users")
      .then(setUsers)
      .catch((err: Error) => setError(err.message));
  useEffect(() => {
    read();
  }, []);
  async function change(
    path: string,
    body: Record<string, unknown>,
    method = "POST",
  ) {
    try {
      await request(path, body, method);
      setError("");
      await read();
      onUpdate();
      return true;
    } catch (err: any) {
      setError(err.message);
      return false;
    }
  }
  const roles = ["viewer", "analyst", "admin"];
  return (
    <article className="records">
      <h3>User management</h3>
      {error && <p role="alert">{error}</p>}
      <form
        onSubmit={async (e) => {
          e.preventDefault();
          const form = e.currentTarget;
          if (await change("users", Object.fromEntries(new FormData(form))))
            form.reset();
        }}
      >
        <label>
          Username{" "}
          <input name="username" required maxLength={32} autoComplete="off" />
        </label>
        <label>
          Temporary password{" "}
          <input
            name="password"
            type="password"
            required
            minLength={14}
            maxLength={128}
            autoComplete="new-password"
          />
        </label>
        <label>
          Role{" "}
          <select name="role">
            {roles.map((role) => (
              <option key={role}>{role}</option>
            ))}
          </select>
        </label>
        <button className="primary">Create local user</button>
      </form>
      <div className="scroll">
        <table>
          <thead>
            <tr>
              <th>Username</th>
              <th>Role</th>
              <th>Sign-in method</th>
              <th>Access</th>
            </tr>
          </thead>
          <tbody>
            {users.map((u) => (
              <tr key={u.id}>
                <td>{u.username}</td>
                <td>
                  {u.local ? (
                    <select
                      aria-label={u.username + " role"}
                      value={u.role}
                      onChange={(e) =>
                        change(
                          "users/" + u.id,
                          { role: e.target.value },
                          "PATCH",
                        )
                      }
                    >
                      {roles.map((role) => (
                        <option key={role}>{role}</option>
                      ))}
                    </select>
                  ) : (
                    u.role
                  )}
                </td>
                <td>{u.local ? "Local" : "OpenID Connect"}</td>
                <td>
                  <button
                    onClick={() =>
                      change("users/" + u.id, { active: !u.active }, "PATCH")
                    }
                  >
                    {u.active ? "Disable" : "Enable"}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </article>
  );
}
