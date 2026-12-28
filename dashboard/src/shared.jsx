export const when = (value) => new Date(value).toLocaleString();

export const Badge = ({ kind }) => (
  <span className={`badge ${kind}`}>{kind.replace("_", " ")}</span>
);

export const Empty = ({ text }) => <p className="muted">{text}</p>;

export function Table({ columns, rows }) {
  return (
    <div className="scroll">
      <table>
        <thead>
          <tr>
            {columns.map((name) => (
              <th key={name}>{name}</th>
            ))}
          </tr>
        </thead>
        <tbody>{rows}</tbody>
      </table>
    </div>
  );
}
