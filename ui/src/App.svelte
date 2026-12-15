<script>
  import { onDestroy, tick } from 'svelte';
  import { createStream } from './stream.svelte.js';
  import { combine } from './pins.js';
  import { eventMatchesFocus, hasMissingKind, isTlsData } from './kinds.js';
  import { explain } from './explain.js';
  import { LAB_ROUTER } from './lab.js';
  import { fieldLabel } from './fieldNames.js';
  import { settings, task, toggleLevel, toggleTeacher, toggleProjector } from './settings.svelte.js';
  import { sessionOf, stepOf, STEP_MARKS } from './session.js';
  import Help from './Help.svelte';
  import Controls from './Controls.svelte';
  import Layers from './Layers.svelte';
  import Letter from './Letter.svelte';
  import Missions from './Missions.svelte';
  import Welcome from './Welcome.svelte';
  import Observer from './Observer.svelte';

  const stream = createStream();
  onDestroy(stream.close);

  const PROTOCOLS = ['ARP', 'DHCP', 'ICMP', 'DNS', 'TCP', 'HTTP', 'TLS'];
  const color = (proto) => `var(--c-${proto.toLowerCase()})`;
  const MAX_COLUMN = 170;
  const MIN_COLUMN = 44;
  const CHAR = 7.4;
  const ROW = 46;
  const HEADER = 30;
  const TOP = 14;

  let enabled = $state(new Set(PROTOCOLS));
  let selectedId = $state(null);
  let follow = $state(true);
  let pinLost = $state(false);
  let scroller = $state();
  const alreadyKnown = localStorage.getItem('paketoprovod.welcomed') !== null || localStorage.getItem('paketoprovod.progress') !== null;
  let tab = $state(alreadyKnown ? 'packet' : 'missions');
  let welcomeOpen = $state(!alreadyKnown);
  let scrollerWidth = $state(900);
  let theme = $state(localStorage.getItem('theme') ?? '');
  let focus = $state(null);
  let inspected = $state(null);

  const known = $derived(combine(stream.state.pinned, stream.state.events));

  const isFocused = (event) =>
    eventMatchesFocus(event, focus);

  $effect(() => {
    if (theme) document.documentElement.dataset.theme = theme;
    else delete document.documentElement.dataset.theme;
    localStorage.setItem('theme', theme);
  });

  const aliases = $derived.by(() => {
    const map = new Map();
    for (const event of known) {
      const get = (name) => event.fields.find((f) => f.name === name)?.value;
      const mac = get('sender_mac') ?? get('client_mac');
      const ip = get('sender_ip') ?? get('your_ip');
      if (mac && ip && ip !== '0.0.0.0') map.set(mac, ip);
    }
    return map;
  });

  const visible = $derived(
    stream.state.events
      .filter((e) => enabled.has(e.proto))
      .map((e) => ({
        ...e,
        from: aliases.get(e.src) ?? e.src,
        to: aliases.get(e.dst) ?? e.dst
      }))
  );

  function rank(host) {
    if (host === 'broadcast') return 2;
    if (host === LAB_ROUTER) return 1;
    if (host.startsWith('10.77.0.') || host.includes(':')) return 0;
    return 3;
  }

  const hosts = $derived.by(() => {
    const seen = [];
    for (const e of visible) {
      for (const h of [e.from, e.to]) if (!seen.includes(h)) seen.push(h);
    }
    return seen
      .map((h, i) => [h, i])
      .sort((a, b) => rank(a[0]) - rank(b[0]) || a[1] - b[1])
      .map(([h]) => h);
  });

  const hostNames = $derived.by(() => {
    const names = new Map();
    for (const event of known) {
      if (event.proto !== 'DNS') continue;
      const qname = event.fields.find((f) => f.name === 'qname')?.value;
      for (const f of event.fields) {
        if (f.name === 'answer' && f.value.startsWith('A ')) names.set(f.value.slice(2), qname);
      }
    }
    return names;
  });

  const deviceNames = $derived.by(() => {
    const byMac = new Map();
    const clients = new Map();
    for (const event of known) {
      if (event.proto !== 'DHCP') continue;
      const get = (name) => event.fields.find((f) => f.name === name)?.value;
      const mac = get('client_mac');
      if (get('hostname')) byMac.set(mac, get('hostname'));
      if (get('message') === 'ACK' && get('your_ip')) clients.set(get('your_ip'), byMac.get(mac) ?? '');
    }
    return clients;
  });

  function hostInfo(host) {
    if (host === 'broadcast') return { icon: '📢', title: 'Все в сети', sub: 'broadcast', term: 'host_broadcast' };
    if (host === LAB_ROUTER) return { icon: '🚪', title: 'Роутер (шлюз)', sub: host, term: 'host_router' };
    if (deviceNames.has(host)) {
      return { icon: '📱', title: deviceNames.get(host) || 'Ваше устройство', sub: host, term: 'host_you' };
    }
    if (host.startsWith('10.77.0.')) return { icon: '💻', title: 'Сосед по сети', sub: host, term: 'host_neighbor' };
    if (host.includes(':')) return { icon: '📱', title: 'Устройство без адреса', sub: host, term: 'host_device' };
    return { icon: '🌐', title: hostNames.get(host) ?? 'Сайт в интернете', sub: host, term: 'host_internet' };
  }

  const layout = $derived.by(() => {
    const items = [];
    let y = TOP;
    let previous = null;
    for (const event of visible) {
      const session = sessionOf(event);
      if (session.key !== previous && session.title) {
        const title = hosts.length
          ? session.title.replace(new RegExp([...hosts].sort((a, b) => b.length - a.length).map((h) => h.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|'), 'g'), (h) => hostInfo(h).title)
          : session.title;
        items.push({ kind: 'header', y, title, id: `h-${event.id}` });
        y += HEADER;
      }
      previous = session.key;
      items.push({ kind: 'packet', y, event, step: stepOf(event) });
      y += ROW;
    }
    return { items, height: y + 20 };
  });

  const selected = $derived(
    inspected ??
    (!follow ? visible.find((e) => e.id === selectedId) : null) ?? visible.at(-1) ?? null
  );

  $effect(() => {
    if (!follow && selectedId !== null && !visible.some((e) => e.id === selectedId)) {
      follow = true;
      selectedId = null;
      pinLost = true;
    }
  });

  function openPinned(event) {
    inspected = { ...event, from: aliases.get(event.src) ?? event.src, to: aliases.get(event.dst) ?? event.dst };
    tab = 'packet';
  }

  function clearAll() {
    inspected = null;
    follow = true;
    selectedId = null;
    pinLost = false;
    stream.clear();
  }

  function toggleFollow() {
    inspected = null;
    follow = !follow;
    pinLost = false;
    selectedId = follow ? null : (selected?.id ?? null);
  }
  const narrow = $derived(scrollerWidth < 520);
  const gutter = $derived(narrow ? 38 : 60);
  const count = $derived(Math.max(hosts.length, 2));
  const column = $derived(
    Math.max(MIN_COLUMN, Math.min(MAX_COLUMN, Math.floor((scrollerWidth - gutter) / count)))
  );
  const width = $derived(gutter + count * column);
  const columnX = (host) => gutter + hosts.indexOf(host) * column + column / 2;

  const fit = (text, room) => {
    const chars = Array.from(text);
    const max = Math.max(5, Math.floor(room / CHAR));
    if (chars.length <= max) return text;
    const keep = max - 1;
    const head = Math.floor(keep * 0.45);
    return `${chars.slice(0, head).join('')}…${chars.slice(chars.length - (keep - head)).join('')}`;
  };

  function labelOf(event, step, x1, x2) {
    const mark = STEP_MARKS[step] ? `${STEP_MARKS[step]} ` : '';
    const room = width - gutter - 12;
    const text = `${mark}${fit(event.label, room - Array.from(mark).length * CHAR)}`;
    const half = (Array.from(text).length * CHAR) / 2;
    const x = Math.min(Math.max((x1 + x2) / 2, gutter + half + 4), width - half - 4);
    return { full: `${mark}${event.label}`, text, x };
  }

  const clockText = (ts) => (narrow ? clock(ts).slice(3) : clock(ts));

  function onPacketKey(key, id) {
    if (key.key === 'Enter' || key.key === ' ') {
      key.preventDefault();
      select(id);
    } else if (key.key === 'ArrowDown' || key.key === 'ArrowUp') {
      key.preventDefault();
      const index = visible.findIndex((e) => e.id === id);
      const next = visible[index + (key.key === 'ArrowDown' ? 1 : -1)];
      if (!next) return;
      selectedId = next.id;
      follow = false;
      pinLost = false;
      tick().then(() => scroller?.querySelector(`[data-id="${next.id}"]`)?.focus());
    }
  }

  $effect(() => {
    layout.items.length;
    const el = scroller;
    if (!el) return;
    const nearBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 120;
    if (nearBottom) tick().then(() => el.scrollTo({ top: el.scrollHeight, behavior: 'smooth' }));
  });

  function toggle(proto) {
    const next = new Set(enabled);
    if (next.has(proto)) next.delete(proto);
    else next.add(proto);
    enabled = next;
  }

  function select(id) {
    inspected = null;
    selectedId = id;
    follow = false;
    pinLost = false;
    tab = 'packet';
  }

  function clock(ts) {
    return new Date(ts).toLocaleTimeString('ru-RU', { hour12: false });
  }

  function cycleTheme() {
    theme = theme === '' ? 'light' : theme === 'light' ? 'dark' : '';
  }

  $effect(() => {
    document.documentElement.classList.toggle('projector', settings.teacher && settings.projector);
  });

  const themeLabel = $derived(theme === 'light' ? 'Светлая' : theme === 'dark' ? 'Тёмная' : 'Авто');
  const agentStale = $derived(hasMissingKind(stream.state.events));
</script>

<header>
  <h1>Пакетопровод</h1>
  <span class="status" class:online={stream.state.connected}>
    {stream.state.connected ? 'на связи' : 'нет связи'}
  </span>
  <Help term="ladder" />
  <button onclick={() => (welcomeOpen = true)}>Как это работает</button>
  <div class="spacer"></div>
  <div class="chips">
    {#each PROTOCOLS as proto}
      <span class="chip-wrap">
        <button class="chip" class:off={!enabled.has(proto)} style="--c:{color(proto)}" onclick={() => toggle(proto)}>
          {proto}
        </button>
        <Help term={proto} />
      </span>
    {/each}
  </div>
  <button onclick={() => (stream.state.paused = !stream.state.paused)}>
    {stream.state.paused ? 'Продолжить' : 'Пауза'}
  </button>
  <button class:on={settings.teacher} onclick={toggleTeacher} title="Режим учителя: ответы к заданиям и пропуск шагов">Учитель</button>
  {#if settings.teacher}
    <button class:on={settings.projector} onclick={toggleProjector} title="Крупный шрифт для проектора">Проектор</button>
  {/if}
  <button onclick={toggleLevel} title="Уровень объяснений">{settings.level === 'simple' ? 'Просто' : 'Подробно'}</button>
  <button onclick={clearAll}>Очистить</button>
  <button onclick={cycleTheme} title="Тема оформления">{themeLabel}</button>
</header>

{#if welcomeOpen}
  <Welcome onclose={() => (welcomeOpen = false)} onmissions={() => (tab = 'missions')} />
{/if}

{#if agentStale}
  <p class="agent-stale" role="alert">Агент на роутере устарел: обновите paketod</p>
{/if}

<main>
  <section class="ladder" bind:this={scroller} bind:clientWidth={scrollerWidth}>
    {#if hosts.length > 0}
      <div class="hosts" style="width:{width}px">
        <div class="gutter" style="width:{gutter}px">
          <Help term="ip_address" />
        </div>
        {#each hosts as host}
          {@const info = hostInfo(host)}
          <div class="host-cell" style="width:{column}px" title="{info.title} · {info.sub}">
            <span class="host-icon">{info.icon}</span>
            <span class="host-title">{info.title}</span>
            <span class="host-addr">{info.sub}</span>
            <Help term={info.term} />
          </div>
        {/each}
      </div>
    {/if}
    {#if visible.length === 0}
      <p class="empty">Ждём пакеты… Подключите устройство к Wi-Fi лаборатории или запустите агент с <code>--demo</code>.</p>
    {:else}
      <svg viewBox="0 0 {width} {layout.height}" {width} height={layout.height} role="img" aria-label="Диаграмма обмена пакетами">
        <defs>
          {#each [...PROTOCOLS, 'drop'] as proto}
            <marker id="arrow-{proto}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">
              <path d="M0,0 L10,5 L0,10 z" style="fill:{color(proto)}" />
            </marker>
          {/each}
        </defs>
        {#each hosts as host}
          <g>
            <line x1={columnX(host)} y1="0" x2={columnX(host)} y2={layout.height - 8} class="lifeline" />
          </g>
        {/each}
        {#each layout.items as item (item.kind === 'header' ? item.id : item.event.id)}
          {#if item.kind === 'header'}
            <g class="session">
              <rect x="0" y={item.y - 4} {width} height={HEADER - 6} rx="4" />
              <text x="10" y={item.y + 12}>{fit(item.title, width - 20)}<title>{item.title}</title></text>
            </g>
          {:else}
            {@const event = item.event}
            {@const y = item.y + 22}
            {@const x1 = columnX(event.from)}
            {@const retx = event.dropped || Number(event.fields.find((f) => f.name === 'attempt')?.value) > 1}
            {@const x2 = event.dropped ? x1 + (columnX(event.to) - x1) * 0.6 : columnX(event.to)}
            {@const text = labelOf(event, item.step, x1, x2)}
            <g
              class="packet"
              class:active={selected?.id === event.id}
              class:dropped={retx}
              class:focus={isFocused(event)}
              role="button"
              tabindex="0"
              data-id={event.id}
              aria-pressed={selected?.id === event.id}
              aria-label="{event.proto}{retx ? ' повтор' : ''}: {event.label}"
              onclick={() => select(event.id)}
              onkeydown={(k) => onPacketKey(k, event.id)}>
              <text x="4" y={y + 4} class="clock">{clockText(event.ts_ms)}</text>
              <rect x="0" y={y - 22} {width} height={ROW} fill="transparent" />
              <line
                {x1}
                {x2}
                y1={y}
                y2={y}
                style="stroke:{retx ? 'var(--c-drop)' : color(event.proto)}"
                stroke-width="2.5"
                pathLength={retx ? undefined : 1}
                marker-end={event.dropped ? undefined : `url(#arrow-${event.proto})`} />
              {#if event.dropped}
                <text x={x2 + (x2 >= x1 ? 10 : -10)} y={y + 5} text-anchor="middle" class="cross">✕</text>
              {/if}
              <text
                x={text.x}
                y={y - 7}
                text-anchor="middle"
                class="packet-label"
                style="fill:{retx ? 'var(--c-drop)' : color(event.proto)}">
                {text.text}<title>{text.full}</title>
              </text>
            </g>
          {/if}
        {/each}
      </svg>
    {/if}
  </section>

  <aside>
    <div class="tabs" role="tablist">
      <button role="tab" aria-selected={tab === 'packet'} class:active={tab === 'packet'} onclick={() => (tab = 'packet')}>Пакет</button>
      <button role="tab" aria-selected={tab === 'missions'} class:active={tab === 'missions'} onclick={() => (tab = 'missions')}>Миссии</button>
      <button role="tab" aria-selected={tab === 'lab'} class:active={tab === 'lab'} onclick={() => (tab = 'lab')}>Лаборатория</button>
      <button role="tab" aria-selected={tab === 'observer'} class:active={tab === 'observer'} onclick={() => (tab = 'observer')}>Провайдер</button>
    </div>
    {#if tab === 'observer'}
      <Observer events={stream.state.events} lab={stream.state.lab} />
    {/if}
    <div hidden={tab !== 'missions'}>
      <Missions events={known} live={stream.state.events} pinned={stream.state.pinned} onopen={openPinned} lab={stream.state.lab} onfocus={(f) => (focus = f)} />
    </div>
    {#if tab === 'lab'}
      <Controls {stream} />
    {:else if tab === 'packet' && selected}
      <button class="follow-toggle" aria-pressed={follow} onclick={toggleFollow}>Следить за последним</button>
      {#if pinLost}
        <p class="pin-note">Выбранный пакет исчез из списка или скрыт фильтром, панель снова следит за последним.</p>
      {/if}
      {#if task.text}
        <div class="task-banner">
          <small>{task.title}</small>
          <p>{task.text}</p>
          <button onclick={() => (tab = 'missions')}>К заданию</button>
        </div>
      {/if}
      <h2 style="color:{selected.dropped ? 'var(--c-drop)' : color(selected.proto)}">
        {selected.proto}{selected.dropped ? ' · потерян' : ''}
        <Help term={selected.proto} />
      </h2>
      <p class="label">{selected.label}</p>
      <p class="time">{clock(selected.ts_ms)} · {selected.from} → {selected.to}</p>
      {#if explain(selected, settings.level)}
        <p class="explain">{explain(selected, settings.level)}</p>
      {/if}
      {#if selected.proto === 'HTTP' && selected.fields.some((f) => f.name === 'body' && /pass/i.test(f.value))}
        <p class="alert">⚠️ Пароль виден прямо в пакете. Так его прочитает любой, кто «слушает» сеть: сосед по Wi-Fi, владелец роутера, провайдер.</p>
      {:else if selected.proto === 'TLS' && selected.fields.some((f) => f.name === 'cert_issuer' && f.value.includes('Lab CA'))}
        <p class="alert">🎭 Сертификат подписан учебным центром Lab CA, а не настоящим. Это подмена (MITM): без установленного Lab CA браузер покажет предупреждение.</p>
      {:else if isTlsData(selected)}
        <p class="alert safe">🔒 Содержимое скрыто. Видны только размер и время, а не то, что внутри.</p>
      {/if}
      <dl>
        {#each selected.fields as field}
          <dt class:hl={focus?.field === field.name && isFocused(selected)}>
            <span class="field-label" class:raw-first={settings.level !== 'simple'}>
              <span class="field-ru">{fieldLabel(field.name)}</span>
              {#if fieldLabel(field.name) !== field.name}<code class="field-raw">{field.name}</code>{/if}
            </span>
            <Help term={field.name} />
          </dt>
          <dd class:hl={focus?.field === field.name && isFocused(selected)}>{field.value}</dd>
        {/each}
      </dl>
      {#if selected.layers?.length}
        <Letter event={selected} />
        <Layers event={selected} />
      {/if}
    {:else if tab === 'packet'}
      <p class="empty">Выберите пакет на диаграмме.</p>
    {/if}
  </aside>
</main>
