const $ = (id) => document.getElementById(id);
const escapeHtml = (value) => String(value ?? '').replace(/[&<>'"]/g, (char) => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;'
}[char]));
const title = (value) => String(value).replaceAll('_', ' ').replace(/\b\w/g, (c) => c.toUpperCase());

async function getJson(url) {
  const response = await fetch(url);
  if (!response.ok) throw new Error(`${url}: ${response.status}`);
  return response.json();
}

function riskClass(risk) {
  if (risk >= 85) return 'high';
  if (risk >= 50) return 'medium';
  return 'low';
}

async function refresh() {
  const [stats, sessions, events, model] = await Promise.all([
    getJson('/api/stats'), getJson('/api/sessions'), getJson('/api/events?limit=40'), getJson('/api/model')
  ]);
  $('totalEvents').textContent = stats.total_events;
  $('sessions').textContent = stats.sessions;
  $('canaryHits').textContent = stats.canary_hits;
  $('criticalEvents').textContent = stats.critical_events;

  const maxIntent = Math.max(1, ...stats.intents.map((item) => item.count));
  $('intents').innerHTML = stats.intents.length ? stats.intents.map((item) => `
    <div class="bar-row"><span>${escapeHtml(title(item.intent))}</span>
      <div class="track"><div class="fill" style="width:${(item.count / maxIntent) * 100}%"></div></div>
      <b>${item.count}</b></div>`).join('') : '<p>No events yet. Run a simulation.</p>';

  $('canaries').innerHTML = stats.canary_tokens.map((token) => `
    <div class="canary"><b>${escapeHtml(token.name)}</b>
    <small>${escapeHtml(token.location)} · ${escapeHtml(token.description)}</small></div>`).join('');

  $('sessionRows').innerHTML = sessions.length ? sessions.map((session) => `
    <tr><td><code>${escapeHtml(session.source_ip)}</code></td>
    <td>${escapeHtml(title(session.intent))}</td>
    <td class="risk ${riskClass(session.max_risk)}">${session.max_risk}</td>
    <td>${session.event_count}</td><td>${session.login_attempts}</td><td>${session.canary_hits}</td>
    <td>${escapeHtml(session.mitre_id)} · ${escapeHtml(session.mitre_name)}</td>
    <td>${new Date(session.last_seen).toLocaleTimeString()}</td></tr>`).join('')
    : '<tr><td colspan="8">No sessions yet.</td></tr>';

  $('events').innerHTML = events.length ? events.map((event) => `
    <article class="event">
      <time>${new Date(event.created_at).toLocaleTimeString()}</time>
      <div><code>${escapeHtml(event.method)} ${escapeHtml(event.path)}</code>
      <span class="badge">${escapeHtml(title(event.intent))}</span>
      <p>${escapeHtml((event.explanation || []).join(' · '))}</p>
      <p>${escapeHtml(event.source_ip)} · ${escapeHtml(event.mitre_id)} ${escapeHtml(event.mitre_name)} · confidence ${Math.round(event.confidence * 100)}%</p></div>
      <strong class="risk ${riskClass(event.risk_score)}">${event.risk_score}</strong>
    </article>`).join('') : '<p>No events yet. Run a simulation.</p>';

  $('modelSummary').textContent = `Random Forest · ${model.samples} synthetic sessions · ${model.features.length} behavioural features · accuracy ${(model.accuracy * 100).toFixed(1)}% · macro F1 ${(model.macro_f1 * 100).toFixed(1)}%`;
}

document.querySelectorAll('[data-scenario]').forEach((button) => {
  button.addEventListener('click', async () => {
    button.disabled = true;
    $('status').textContent = `Running ${title(button.dataset.scenario)} simulation…`;
    try {
      const result = await fetch(`/api/simulate/${button.dataset.scenario}`, { method: 'POST' }).then((r) => r.json());
      $('status').textContent = `${title(result.scenario)} complete: ${result.events_created} events captured and classified.`;
      await refresh();
    } catch (error) {
      $('status').textContent = `Simulation failed: ${error.message}`;
    } finally {
      button.disabled = false;
    }
  });
});

$('clear').addEventListener('click', async () => {
  await fetch('/api/events', { method: 'DELETE' });
  $('status').textContent = 'Events cleared.';
  await refresh();
});

refresh().catch((error) => { $('status').textContent = `Dashboard error: ${error.message}`; });
setInterval(() => refresh().catch(() => {}), 5000);
