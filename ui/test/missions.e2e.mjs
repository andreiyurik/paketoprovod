import { MISSIONS } from '../src/missions.js';

const BASE = (process.argv[2] ?? process.env.AGENT_URL ?? 'http://127.0.0.1:8096').replace(/\/$/, '');
const STEP_TIMEOUT_MS = Number(process.env.STEP_TIMEOUT_MS ?? 90000);
const LATE_WINDOW = Number(process.env.LATE_WINDOW ?? 60);
const PASSIVE_WAIT_MS = Number(process.env.PASSIVE_WAIT_MS ?? 30000);
const MAX_EVENTS = 600;
const INITIAL_LAB = { mode: 'passive', chaos: { delay: 0, jitter: 0, loss: 0 } };
const CANDIDATE_LABS = [
  { mode: 'passive', chaos: { delay: 0, jitter: 0, loss: 0 } },
  { mode: 'passive', chaos: { delay: 200, jitter: 100, loss: 20 } },
  { mode: 'mitm', chaos: { delay: 0, jitter: 0, loss: 0 } }
];

const events = [];
const seen = [];
let sequence = 0;
let lab = null;
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function call(path, body) {
  const response = await fetch(BASE + path, {
    method: body === undefined ? 'GET' : 'POST',
    headers: { 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body)
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error ?? response.statusText);
  return data;
}

async function refreshLab() {
  lab = await call('/api/state');
  return lab;
}

async function applyLab(target) {
  if (JSON.stringify(target.chaos) !== JSON.stringify(lab.chaos)) lab = await call('/api/chaos', target.chaos);
  if (target.mode !== lab.mode) lab = await call('/api/mode', { mode: target.mode, confirm: target.mode === 'mitm' });
}

function connect() {
  const socket = new WebSocket(BASE.replace(/^http/, 'ws') + '/ws');
  socket.onmessage = (message) => {
    const event = JSON.parse(message.data);
    event.id = ++sequence;
    events.push(event);
    seen.push(event);
    if (events.length > MAX_EVENTS) events.shift();
  };
  socket.onerror = () => {};
  return socket;
}

const allFields = (event) => [
  ...event.fields.map((f) => ({ where: 'fields', ...f })),
  ...(event.layers ?? []).flatMap((l) => l.fields.map((f) => ({ where: l.name, ...f })))
];

const answersOf = (value) => (Array.isArray(value) ? value : value == null ? [] : [value]).map(String).filter((v) => v.trim() !== '');

function locate(value, focus) {
  const preferred = focus ? events.filter((e) => e.proto === focus.proto && e.label.includes(focus.text)) : [];
  for (let i = preferred.length - 1; i >= 0; i--) {
    const event = preferred[i];
    const hit = allFields(event).find((f) => String(f.value) === value) ?? allFields(event).find((f) => String(f.value).includes(value));
    if (hit) return { event, field: hit, age: events.length - 1 - events.indexOf(event) };
  }
  for (let i = events.length - 1; i >= 0; i--) {
    const event = events[i];
    const hit = allFields(event).find((f) => String(f.value) === value) ?? allFields(event).find((f) => String(f.value).includes(value));
    if (hit) return { event, field: hit, age: events.length - 1 - i };
    if (event.label === value || event.label.includes(value)) return { event, field: { name: 'label' }, age: events.length - 1 - i };
  }
  return null;
}

const describe = (hit) => `#${hit.event.id} ${hit.event.proto} "${hit.event.label}" ${hit.field.where ?? ''}.${hit.field.name} (${hit.age} назад)`;

function needsLab(step) {
  return step.kind === 'observe' && step.done.length >= 2 && /lab/.test(step.done.toString());
}

function plan(step) {
  const current = lab;
  if (step.done(events, current)) return null;
  return CANDIDATE_LABS.find((candidate) => step.done(events, candidate)) ?? undefined;
}

async function waitFor(predicate, timeoutMs) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (predicate()) return true;
    await sleep(250);
  }
  return predicate();
}

const rows = [];
const record = (mission, index, kind, status, evidence) => rows.push({ mission, step: index, kind, status, evidence });

function extractHintFields(step) {
  const names = new Set();
  for (const hint of step.hints ?? []) {
    for (const match of hint.matchAll(/\b[a-z][a-z0-9]*(?:_[a-z0-9]+)+\b/g)) names.add(match[0]);
    for (const match of hint.matchAll(/[Пп]оле\s+([a-z][a-z0-9_]*)/g)) names.add(match[1]);
  }
  return [...names];
}

function focusMatches(focus) {
  return seen.filter((e) => e.proto === focus.proto && e.label.includes(focus.text));
}

function checkFocusAndHints(mission, index, step) {
  const problems = [];
  if (step.focus) {
    const matching = focusMatches(step.focus);
    if (matching.length === 0) problems.push(`focus ${JSON.stringify(step.focus)} не совпал ни с одним событием`);
    else {
      if (step.focus.field && !matching.some((e) => allFields(e).some((f) => f.name === step.focus.field)))
        problems.push(`focus.field ${step.focus.field} нет у сфокусированных событий`);
      for (const name of extractHintFields(step)) {
        if (!matching.some((e) => allFields(e).some((f) => f.name === name))) problems.push(`подсказка называет поле ${name}, его нет у сфокусированного события`);
      }
    }
  } else {
    for (const name of extractHintFields(step)) {
      if (!seen.some((e) => allFields(e).some((f) => f.name === name))) problems.push(`подсказка называет поле ${name}, его нет ни у одного события`);
    }
  }
  return problems;
}

async function runStep(mission, index, step) {
  const label = `${mission.id}`;
  const extra = checkFocusAndHints(mission, index, step);
  const suffix = extra.length ? ` | ${extra.join('; ')}` : '';
  const failed = extra.length > 0;
  let status;
  let evidence;

  if (step.kind === 'observe') {
    const immediate = step.done(events, lab);
    if (immediate) {
      status = 'auto-passed-without-action';
      evidence = needsLab(step) ? `lab=${JSON.stringify(lab)}` : 'условие истинно в момент начала шага';
      const requiresAction = needsLab(step) || /включите|нажмите|верните|переключ/i.test(step.text);
      if (!requiresAction) {
        status = 'ok';
        evidence = `${evidence} (ожидание трафика, действие не требуется)`;
      }
    } else {
      const target = plan(step);
      if (target) await applyLab(target);
      let reached = await waitFor(() => step.done(events, lab), target ? STEP_TIMEOUT_MS : PASSIVE_WAIT_MS);
      let used = target;
      if (!reached && !target) {
        for (const candidate of CANDIDATE_LABS.slice(1)) {
          await applyLab(candidate);
          reached = await waitFor(() => step.done(events, lab), STEP_TIMEOUT_MS);
          if (reached) {
            used = candidate;
            break;
          }
        }
      }
      status = reached ? 'ok' : 'timeout';
      evidence = used ? `действие: mode=${used.mode} chaos=${JSON.stringify(used.chaos)}` : 'дождались трафика';
      if (reached && used && !target && !/включите|нажмите|верните|переключ|режим|пресет/i.test(step.text)) {
        status = 'needs-undocumented-action';
      }
    }
  } else {
    const expected = answersOf(step.kind === 'choice' ? step.correct(events) : step.expected(events));
    if (expected.length === 0) {
      status = 'unobtainable';
      evidence = 'ответ пустой на текущем буфере';
    } else if (step.kind === 'choice') {
      const options = step.options(events);
      if (!Array.isArray(options) || options.length === 0) {
        status = 'unobtainable';
        evidence = 'options() пуст';
      } else if (!expected.every((a) => options.includes(a))) {
        status = 'unobtainable';
        evidence = `correct ${JSON.stringify(expected)} не входит в options ${JSON.stringify(options)}`;
      } else {
        status = 'ok';
        const hit = locate(expected[0], step.focus);
        evidence = hit ? `ответ "${expected[0]}" ← ${describe(hit)}` : `ответ из options (${expected[0].slice(0, 40)})`;
      }
    } else {
      const hits = expected.map((a) => ({ a, hit: locate(a, step.focus) }));
      const missing = hits.filter((h) => !h.hit);
      if (missing.length) {
        status = 'unobtainable';
        evidence = `нет в полях событий: ${missing.map((m) => m.a).join(', ')}`;
      } else {
        status = 'ok';
        evidence = hits.map((h) => `"${h.a}" ← ${describe(h.hit)}`).join(' | ');
      }
    }
  }

  if (status === 'ok' && step.kind !== 'observe') {
    const late = events.slice(-LATE_WINDOW);
    const lateAnswers = answersOf(step.kind === 'choice' ? step.correct(late) : step.expected(late));
    const lateOptions = step.kind === 'choice' ? step.options(late) : null;
    const lost = lateAnswers.length === 0 || (lateOptions !== null && (!lateOptions || !lateAnswers.every((a) => lateOptions.includes(a))));
    if (lost) {
      status = 'scroll-fragile';
      evidence = `${evidence} | ответ недоступен в последних ${LATE_WINDOW} событиях`;
    }
  }
  if (failed && status === 'ok') status = 'focus/hint';
  record(label, index, step.kind, status, evidence + suffix);
}

async function main() {
  await refreshLab();
  const socket = connect();
  await waitFor(() => events.length > 0, 15000);
  if (!events.length) throw new Error('нет событий от агента');
  await sleep(3000);

  for (const mission of MISSIONS) {
    await applyLab(INITIAL_LAB);
    for (let index = 0; index < mission.steps.length; index++) await runStep(mission, index, mission.steps[index]);
  }

  await applyLab(INITIAL_LAB);
  await refreshLab();

  socket.close();
  await applyLab(INITIAL_LAB);
}

let exitCode = 0;
try {
  await main();
} catch (error) {
  console.error('ошибка:', error.message);
  exitCode = 2;
  try {
    await refreshLab();
    await applyLab(INITIAL_LAB);
  } catch {}
}

console.table(rows);
const bad = rows.filter((r) => r.status !== 'ok');
for (const r of bad) console.log(`${r.mission}#${r.step} ${r.kind} ${r.status}: ${r.evidence}`);
console.log(`итого: ${rows.length - bad.length}/${rows.length} ok`);
process.exit(exitCode || (bad.length ? 1 : 0));
