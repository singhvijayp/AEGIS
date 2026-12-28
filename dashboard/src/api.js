export class AuthError extends Error {}

async function get(path, token) {
  const response = await fetch(path, {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (response.status === 401) throw new AuthError("That admin token was not accepted.");
  if (!response.ok) throw new Error(`Server error ${response.status}`);
  return response.json();
}

export async function loadAll(token) {
  const [agents, incidents, actions, events] = await Promise.all([
    get("/agents", token),
    get("/incidents?limit=500", token),
    get("/actions?limit=500", token),
    get("/events?limit=15", token),
  ]);
  return { agents, incidents, actions, events };
}
