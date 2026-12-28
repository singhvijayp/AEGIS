import { Badge, Empty, Table, when } from "./shared.jsx";

const LEVELS = ["critical", "high", "medium", "low", "info"];

export default function Overview({ data }) {
  const { agents, incidents, actions, events } = data;
  const now = Date.now();
  const online = agents.filter((a) => now - new Date(a.last_seen) < 90_000);
  const blocked = actions.filter((a) => a.outcome === "blocked");
  const unexpired = blocked.filter(
    (a) => new Date(a.occurred_at).getTime() + a.seconds * 1000 > now,
  );
  const cards = [
    ["Agents online", `${online.length} / ${agents.length}`],
    ["Incidents", incidents.length],
    ["Verified blocks", blocked.length],
    ["Unexpired blocks", unexpired.length],
  ];

  return (
    <>
      <div className="cards">
        {cards.map(([label, value]) => (
          <section key={label}>
            <span className="muted">{label}</span>
            <b>{value}</b>
          </section>
        ))}
      </div>
      <p className="muted small">
        Counts cover the latest 500 records. Manual unblocks are not reported yet.
      </p>

      <div className="grid">
        <section>
          <h2>Incident severity</h2>
          {incidents.length === 0 && <Empty text="No incidents yet." />}
          {incidents.length > 0 &&
            LEVELS.map((level) => {
              const count = incidents.filter((i) => i.severity === level).length;
              return (
                <div className="bar" key={level}>
                  <span>{level}</span>
                  <i>
                    <em
                      className={level}
                      style={{ width: `${(100 * count) / incidents.length}%` }}
                    />
                  </i>
                  <span>{count}</span>
                </div>
              );
            })}
        </section>
        <section>
          <h2>Agents</h2>
          {agents.length === 0 ? (
            <Empty text="No agent has checked in." />
          ) : (
            <Table
              columns={["Agent", "Status", "Last seen"]}
              rows={agents.map((a) => (
                <tr key={a.agent_id}>
                  <td title={a.agent_id}>{a.agent_id.slice(0, 8)}</td>
                  <td>
                    <Badge kind={online.includes(a) ? "online" : "offline"} />
                  </td>
                  <td>{when(a.last_seen)}</td>
                </tr>
              ))}
            />
          )}
        </section>
      </div>

      <section>
        <h2>Recent actions</h2>
        {actions.length === 0 ? (
          <Empty text="No actions recorded." />
        ) : (
          <Table
            columns={["Time", "Address", "Result", "Duration"]}
            rows={actions.slice(0, 8).map((a) => (
              <tr key={a.action_id}>
                <td>{when(a.occurred_at)}</td>
                <td>{a.ip}</td>
                <td>
                  <Badge kind={a.outcome} />
                </td>
                <td>{Math.round(a.seconds / 60)} min</td>
              </tr>
            ))}
          />
        )}
      </section>

      <section>
        <h2>Latest events</h2>
        {events.length === 0 ? (
          <Empty text="No events received." />
        ) : (
          <Table
            columns={["Time", "Event", "User", "Address"]}
            rows={events.map((e) => (
              <tr key={e.event_id}>
                <td>{when(e.occurred_at)}</td>
                <td>{e.event_type.replaceAll("_", " ")}</td>
                <td>{e.username ?? "unknown"}</td>
                <td>{e.source_ip ?? "unknown"}</td>
              </tr>
            ))}
          />
        )}
      </section>
    </>
  );
}
