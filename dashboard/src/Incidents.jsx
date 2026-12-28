import { useState } from "react";
import { Badge, Empty, Table, when } from "./shared.jsx";

export default function Incidents({ data }) {
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("");
  const [sort, setSort] = useState("last_seen");
  const [chosen, setChosen] = useState(null);

  const term = search.toLowerCase();
  const shown = data.incidents
    .filter((i) => !severity || i.severity === severity)
    .filter((i) =>
      [i.title, i.source_ip, ...i.usernames].join(" ").toLowerCase().includes(term),
    )
    .sort((a, b) =>
      sort === "risk_score"
        ? b.risk_score - a.risk_score
        : new Date(b.last_seen) - new Date(a.last_seen),
    );
  const detail = data.incidents.find((i) => i.incident_id === chosen);
  const action = data.actions.find((a) => a.incident_id === chosen);

  return (
    <>
      <div className="filters">
        <input
          aria-label="Search incidents"
          placeholder="Search address, user or title"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <select aria-label="Severity" value={severity} onChange={(e) => setSeverity(e.target.value)}>
          <option value="">All severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
        </select>
        <select aria-label="Sort by" value={sort} onChange={(e) => setSort(e.target.value)}>
          <option value="last_seen">Newest first</option>
          <option value="risk_score">Highest risk first</option>
        </select>
      </div>

      {detail && (
        <section className="detail">
          <button onClick={() => setChosen(null)}>Close</button>
          <h2>{detail.title}</h2>
          <dl>
            <dt>Address</dt>
            <dd>{detail.source_ip}</dd>
            <dt>Users tried</dt>
            <dd>{detail.usernames.join(", ") || "unknown"}</dd>
            <dt>First seen</dt>
            <dd>{when(detail.first_seen)}</dd>
            <dt>Last seen</dt>
            <dd>{when(detail.last_seen)}</dd>
            <dt>Events</dt>
            <dd>{detail.event_ids.length}</dd>
            <dt>Response</dt>
            <dd>{action ? <Badge kind={action.outcome} /> : "none recorded"}</dd>
          </dl>
        </section>
      )}

      <section>
        {shown.length === 0 ? (
          <Empty text="No incidents match." />
        ) : (
          <Table
            columns={["Time", "Severity", "Risk", "Address", "Title"]}
            rows={shown.map((i) => (
              <tr key={i.incident_id}>
                <td>{when(i.last_seen)}</td>
                <td>
                  <Badge kind={i.severity} />
                </td>
                <td>{i.risk_score}</td>
                <td>{i.source_ip}</td>
                <td>
                  <button className="link" onClick={() => setChosen(i.incident_id)}>
                    {i.title}
                  </button>
                </td>
              </tr>
            ))}
          />
        )}
      </section>
    </>
  );
}
