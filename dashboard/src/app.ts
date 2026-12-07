type Metric = 'temperature' | 'humidity' | 'vibration' | 'voltage' | 'current' | 'energy';
type Sample = Record<Metric, number> & { sequence: number; timestamp_ms: number };
type Twin = { id: string; label: string; phase: string; online: boolean; latest: Sample | null; actuator: string };
type Reading = { id: number; sample: Sample };
type Alert = { id: number; time_ms: number; device: string; source: string; kind: string; score: number };
type Status = { source: string; time_ms: number; devices: number; energy_wh: number; outbox: number; outbox_limit: number; link: { configured: boolean; online: boolean } };

const measurements: ReadonlyArray<readonly [Metric, string, string]> = [
  ['temperature', 'Temperature', '°C'], ['humidity', 'Humidity', '%'], ['vibration', 'Vibration', 'mm/s'],
  ['voltage', 'Voltage', 'V'], ['current', 'Current', 'A'], ['energy', 'Energy', 'Wh'],
];
const labels = new Map(measurements.map(([key, label, unit]) => [key, { label, unit }]));
const numbers = new Intl.NumberFormat(undefined, { maximumFractionDigits: 2 });
const date = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'medium' });

function element<T extends HTMLElement>(id: string, type: { new(): T }): T {
  const node = document.getElementById(id);
  if (!(node instanceof type)) throw new Error(`Missing ${id}`);
  return node;
}
function text(id: string, value: string): void { element(id, HTMLElement).textContent = value; }
function make<K extends keyof HTMLElementTagNameMap>(tag: K, value?: string): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (value !== undefined) node.textContent = value;
  return node;
}

const login = element('login', HTMLFormElement);
const access = element('token', HTMLInputElement);
const workspace = element('workspace', HTMLDivElement);
const filter = element('filter', HTMLInputElement);
const chart = element('plot', HTMLCanvasElement);
const logout = element('signout', HTMLButtonElement);
const exportButton = element('export', HTMLButtonElement);
const previous = element('previous', HTMLButtonElement);
const next = element('next', HTMLButtonElement);
const pageSize = 10;
let bearer = '';
let fleet: Twin[] = [];
let history: Reading[] = [];
let selected = '';
let metric: Metric = 'temperature';
let page = 0;
let selectionEpoch = 0;
let session = new AbortController();
let refreshing: AbortSignal | undefined;

function beginSession(token: string): void {
  session.abort();
  session = new AbortController();
  bearer = token;
}

async function request(path: string, sessionSignal = session.signal): Promise<Response> {
  sessionSignal.throwIfAborted();
  const signal = AbortSignal.any([sessionSignal, AbortSignal.timeout(6000)]);
  const response = await fetch(`/api/v1${path}`, { headers: { Authorization: `Bearer ${bearer}` }, signal });
  if (response.status === 401) throw new Error('The access token was rejected.');
  if (response.status === 403) throw new Error('This token cannot access the operations dashboard.');
  if (!response.ok) throw new Error(`The gateway returned HTTP ${response.status}.`);
  return response;
}

async function get<T>(path: string, signal = session.signal): Promise<T> {
  return (await request(path, signal)).json() as Promise<T>;
}

function setBadge(label: string, state: string): void {
  const node = element('gateway', HTMLSpanElement);
  node.className = `status ${state}`;
  node.replaceChildren(make('i'), document.createTextNode(label));
}

function draw(): void {
  const ctx = chart.getContext('2d');
  if (!ctx || chart.clientWidth === 0) return;
  const ratio = Math.min(window.devicePixelRatio || 1, 2);
  const width = chart.clientWidth;
  const height = chart.clientHeight;
  chart.width = width * ratio;
  chart.height = height * ratio;
  ctx.scale(ratio, ratio);
  const values = history.map((row) => row.sample[metric]);
  const last = values.at(-1);
  const setting = labels.get(metric);
  element('empty-chart', HTMLElement).hidden = last !== undefined;
  text('reading-count', `${values.length} ${values.length === 1 ? 'reading' : 'readings'}`);
  text('latest-value', last === undefined ? '—' : `${numbers.format(last)} ${setting?.unit ?? ''}`);
  chart.setAttribute('aria-label', `${setting?.label ?? metric} history, ${values.length} readings${last === undefined ? '' : `, latest ${numbers.format(last)} ${setting?.unit ?? ''}`}`);
  if (last === undefined) return;
  const min = Math.min(...values);
  const max = Math.max(...values);
  const padding = Math.max((max - min) * .1, .01);
  const low = min - padding;
  const high = max + padding;
  const left = 60;
  const top = 14;
  const bottom = height - 23;
  const right = width - 18;
  ctx.font = '11px system-ui';
  ctx.textAlign = 'right';
  for (let index = 0; index <= 4; index += 1) {
    const y = top + (bottom - top) * index / 4;
    ctx.strokeStyle = '#283b4c';
    ctx.beginPath(); ctx.moveTo(left, y); ctx.lineTo(right, y); ctx.stroke();
    ctx.fillStyle = '#99adc2';
    ctx.fillText(numbers.format(high - (high - low) * index / 4), left - 8, y + 4);
  }
  const points = values.map((value, index) => ({
    x: values.length === 1 ? right : left + (right - left) * index / (values.length - 1),
    y: bottom - (bottom - top) * (value - low) / (high - low),
  }));
  const first = points[0];
  const end = points.at(-1);
  if (!first || !end) return;
  const paint = ctx.createLinearGradient(0, top, 0, bottom);
  paint.addColorStop(0, '#62dfd24d'); paint.addColorStop(1, '#62dfd207');
  ctx.beginPath(); ctx.moveTo(first.x, bottom);
  for (const point of points) ctx.lineTo(point.x, point.y);
  ctx.lineTo(end.x, bottom); ctx.closePath(); ctx.fillStyle = paint; ctx.fill();
  ctx.beginPath(); ctx.moveTo(first.x, first.y);
  for (const point of points) ctx.lineTo(point.x, point.y);
  ctx.strokeStyle = '#62dfd2'; ctx.lineWidth = 2; ctx.stroke();
  ctx.beginPath(); ctx.arc(end.x, end.y, 3.5, 0, 2 * Math.PI); ctx.fillStyle = '#62dfd2'; ctx.fill();
  ctx.textAlign = 'left'; ctx.fillStyle = '#99adc2'; ctx.fillText('Earlier', left, height - 5);
  ctx.textAlign = 'right'; ctx.fillText('Latest', right, height - 5);
}

async function loadHistory(id: string): Promise<void> {
  if (!id) return;
  const epoch = ++selectionEpoch;
  const data = await get<Reading[]>(`/devices/${encodeURIComponent(id)}/history?limit=120`);
  if (selected === id && epoch === selectionEpoch) { history = data; draw(); }
}

async function select(id: string): Promise<void> {
  selected = id;
  history = [];
  exportButton.disabled = !id;
  text('selected-device', fleet.find((device) => device.id === id)?.label ?? '');
  draw();
  renderFleet();
  await loadHistory(id);
}

function measurement(value: number | undefined, unit: string): string {
  return value === undefined ? '—' : `${numbers.format(value)} ${unit}`;
}

function renderFleet(): void {
  const term = filter.value.trim().toLowerCase();
  const matches = fleet.filter((device) => `${device.label} ${device.id}`.toLowerCase().includes(term));
  const lastPage = Math.max(0, Math.ceil(matches.length / pageSize) - 1);
  page = Math.min(page, lastPage);
  const tbody = element('devices', HTMLTableSectionElement);
  const focusedDevice = document.activeElement instanceof HTMLButtonElement
    ? document.activeElement.dataset.device : undefined;
  const rows = matches.slice(page * pageSize, (page + 1) * pageSize).map((device) => {
    const row = make('tr');
    const link = make('button', device.label);
    link.className = 'device-link';
    link.setAttribute('aria-pressed', String(device.id === selected));
    link.dataset.device = device.id;
    link.addEventListener('click', () => {
      const signal = session.signal;
      void select(device.id).catch((error: unknown) => {
        if (!signal.aborted) showError(error);
      });
    });
    const health = make('span', device.online ? 'Online' : device.phase === 'active' ? 'Offline' : device.phase);
    health.className = `health ${device.online ? '' : device.phase === 'active' ? 'warning' : 'neutral'}`;
    for (const value of [link, health, measurement(device.latest?.temperature, '°C'), measurement(device.latest?.vibration, 'mm/s'), measurement(device.latest?.energy, 'Wh'), device.actuator]) {
      const cell = make('td'); cell.append(value); row.append(cell);
    }
    return row;
  });
  if (!rows.length) { const row = make('tr'); const empty = make('td', 'No matching devices'); empty.colSpan = 6; row.append(empty); rows.push(row); }
  tbody.replaceChildren(...rows);
  if (focusedDevice) {
    const replacement = Array.from(tbody.querySelectorAll('button')).find((button) => button.dataset.device === focusedDevice);
    (replacement ?? filter).focus({ preventScroll: true });
  }
  previous.disabled = page === 0;
  next.disabled = page >= lastPage;
  text('fleet-summary', matches.length ? `${page * pageSize + 1}–${Math.min(matches.length, (page + 1) * pageSize)} of ${matches.length} devices` : '0 devices');
}

function renderAlerts(alerts: Alert[]): void {
  const visible = alerts.slice(0, 8).map((alert) => {
    const item = make('li');
    const kind = make('span', alert.kind); kind.className = 'alert-kind';
    const title = fleet.find((device) => device.id === alert.device)?.label ?? alert.device;
    item.append(make('b', title), kind, make('small', `${alert.source} · ${date.format(alert.time_ms)}`));
    return item;
  });
  if (!visible.length) { const empty = make('li', 'No alerts recorded'); empty.className = 'empty'; visible.push(empty); }
  element('alerts', HTMLOListElement).replaceChildren(...visible);
}

function showError(error: unknown): void {
  const target = element(workspace.hidden ? 'login-error' : 'message', HTMLParagraphElement);
  target.textContent = error instanceof Error ? error.message : 'The gateway request failed.';
  target.hidden = false;
}

async function loadFleet(signal: AbortSignal): Promise<Twin[]> {
  const result: Twin[] = [];
  let after = '';
  for (let index = 0; index < 50; index += 1) {
    const devices = await get<Twin[]>(`/devices?limit=200&after_device=${encodeURIComponent(after)}`, signal);
    result.push(...devices);
    if (devices.length < 200) break;
    after = devices.at(-1)?.id ?? '';
  }
  return result;
}

async function refresh(): Promise<void> {
  const signal = session.signal;
  if (!bearer || refreshing === signal) return;
  refreshing = signal;
  try {
    const [status, devices, alerts] = await Promise.all([
      get<Status>('/status', signal), loadFleet(signal), get<Alert[]>('/alerts?limit=100', signal),
    ]);
    if (signal.aborted) return;
    fleet = devices;
    workspace.hidden = false;
    login.hidden = true;
    logout.hidden = false;
    element('message', HTMLElement).hidden = true;
    element('login-error', HTMLElement).hidden = true;
    setBadge(`${status.source} connected`, '');
    text('clock', date.format(status.time_ms));
    text('device-count', numbers.format(status.devices));
    text('energy', `${numbers.format(status.energy_wh / 1000)} kWh`);
    text('anomaly-count', numbers.format(alerts.filter((alert) => alert.kind === 'anomaly').length));
    text('wan', status.link.configured ? status.link.online ? 'Online' : 'Offline' : 'Local only');
    text('outbox', status.link.configured ? `${numbers.format(status.outbox)} / ${numbers.format(status.outbox_limit)} queued` : 'Replication disabled');
    renderAlerts(alerts);
    if (!selected || !fleet.some((device) => device.id === selected)) await select(fleet[0]?.id ?? '');
    else { renderFleet(); await loadHistory(selected); }
  } catch (error) {
    if (!signal.aborted) { setBadge('Gateway unavailable', 'warning'); showError(error); }
  } finally {
    if (refreshing === signal) refreshing = undefined;
  }
}

for (const [value, label] of measurements) {
  const button = make('button', label);
  button.setAttribute('aria-pressed', String(value === metric));
  button.addEventListener('click', () => {
    metric = value;
    for (const child of element('metrics', HTMLElement).children) child.setAttribute('aria-pressed', String(child === button));
    draw();
  });
  element('metrics', HTMLElement).append(button);
}

login.addEventListener('submit', (event) => {
  event.preventDefault();
  beginSession(access.value.trim());
  access.value = '';
  void refresh();
});
logout.addEventListener('click', () => {
  beginSession('');
  fleet = []; history = []; selected = ''; selectionEpoch += 1;
  filter.value = ''; page = 0;
  element('login-error', HTMLElement).hidden = true;
  workspace.hidden = true; login.hidden = false; logout.hidden = true;
  setBadge('Awaiting sign-in', 'neutral'); text('clock', 'Local gateway'); access.focus();
});
filter.addEventListener('input', () => { page = 0; renderFleet(); });
previous.addEventListener('click', () => { page -= 1; renderFleet(); });
next.addEventListener('click', () => { page += 1; renderFleet(); });
exportButton.addEventListener('click', () => {
  if (!selected) return;
  const device = selected;
  const signal = session.signal;
  void request(`/telemetry?device=${encodeURIComponent(device)}&format=csv&limit=2000`, signal)
    .then((response) => response.blob()).then((blob) => {
      if (signal.aborted) return;
      const url = URL.createObjectURL(blob);
      const download = make('a'); download.href = url; download.download = `${device}-telemetry.csv`; download.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    }).catch((error: unknown) => {
      if (!signal.aborted) showError(error);
    });
});
new ResizeObserver(draw).observe(chart);
window.setInterval(() => { void refresh(); }, 4000);

export {};
