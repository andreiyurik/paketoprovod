<script>
  import { onDestroy, tick } from 'svelte';
  import { createStream } from './stream.svelte.js';
  import { explain } from './explain.js';

  const stream = createStream();
  onDestroy(stream.close);

  const PROTOCOLS = ['ARP', 'DHCP', 'DNS', 'TCP'];
  const COLORS = { ARP: '#e0a526', DHCP: '#3b9ae1', DNS: '#4fb477', TCP: '#c76ad0' };
  const COLUMN = 170;
  const ROW = 46;
  const TOP = 56;
  const LAB_ROUTER = '10.77.0.1';
  const VISIBLE_LIMIT = 40;

  let enabled = $state(new Set(PROTOCOLS));
  let selectedId = $state(null);
  let scroller = $state();

  const aliases = $derived.by(() => {
    const map = new Map();
    for (const event of stream.state.events) {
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
      .slice(-VISIBLE_LIMIT)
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
    return seen.map((h, i) => [h, i]).sort((a, b) => rank(a[0]) - rank(b[0]) || a[1] - b[1]).map(([h]) => h);
  });

  $effect(() => {
    visible.length;
    const el = scroller;
    if (!el) return;
    const nearBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 120;
    if (nearBottom) tick().then(() => el.scrollTo({ top: el.scrollHeight, behavior: 'smooth' }));
  });

  const selected = $derived(visible.find((e) => e.id === selectedId) ?? visible.at(-1) ?? null);
  const width = $derived(Math.max(hosts.length, 2) * COLUMN);
  const height = $derived(TOP + visible.length * ROW + 20);
  const columnX = (host) => hosts.indexOf(host) * COLUMN + COLUMN / 2;

  function toggle(proto) {
    const next = new Set(enabled);
    if (next.has(proto)) next.delete(proto);
    else next.add(proto);
    enabled = next;
  }

  function clock(ts) {
    return new Date(ts).toLocaleTimeString('ru-RU', { hour12: false });
  }
</script>

<header>
  <h1>Пакетопровод</h1>
  <span class="status" class:online={stream.state.connected}>
    {stream.state.connected ? 'на связи' : 'нет связи'}
  </span>
  <div class="spacer"></div>
  {#each PROTOCOLS as proto}
    <button class="chip" class:off={!enabled.has(proto)} style="--c:{COLORS[proto]}" onclick={() => toggle(proto)}>
      {proto}
    </button>
  {/each}
  <button onclick={() => (stream.state.paused = !stream.state.paused)}>
    {stream.state.paused ? 'Продолжить' : 'Пауза'}
  </button>
  <button onclick={stream.clear}>Очистить</button>
</header>

<main>
  <section class="ladder" bind:this={scroller}>
    {#if visible.length === 0}
      <p class="empty">Ждём пакеты… Подключите устройство к Wi-Fi лаборатории или запустите агент с <code>--demo</code>.</p>
    {:else}
      <svg viewBox="0 0 {width} {height}" width={width} {height} role="img" aria-label="Диаграмма обмена пакетами">
        <defs>
          {#each PROTOCOLS as proto}
            <marker id="arrow-{proto}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">
              <path d="M0,0 L10,5 L0,10 z" fill={COLORS[proto]} />
            </marker>
          {/each}
        </defs>
        {#each hosts as host}
          <g>
            <text x={columnX(host)} y="26" text-anchor="middle" class="host">{host}</text>
            <line x1={columnX(host)} y1="38" x2={columnX(host)} y2={height - 8} class="lifeline" />
          </g>
        {/each}
        {#each visible as event, index (event.id)}
          {@const y = TOP + index * ROW + 18}
          {@const x1 = columnX(event.from)}
          {@const x2 = columnX(event.to)}
          <g class="packet" class:active={selected?.id === event.id} role="button" tabindex="0"
             onclick={() => (selectedId = event.id)} onkeydown={(k) => k.key === 'Enter' && (selectedId = event.id)}>
            <text x="6" y={y + 4} class="clock">{clock(event.ts_ms)}</text>
            <rect x="0" y={y - 22} {width} height={ROW} fill="transparent" />
            <line {x1} {x2} y1={y} y2={y} stroke={COLORS[event.proto]} stroke-width="2.5"
                  marker-end="url(#arrow-{event.proto})" />
            <text x={(x1 + x2) / 2} y={y - 7} text-anchor="middle" fill={COLORS[event.proto]}>{event.label}</text>
          </g>
        {/each}
      </svg>
    {/if}
  </section>

  <aside>
    {#if selected}
      <h2 style="color:{COLORS[selected.proto]}">{selected.proto}</h2>
      <p class="label">{selected.label}</p>
      <p class="time">{clock(selected.ts_ms)} · {selected.from} → {selected.to}</p>
      {#if explain(selected)}
        <p class="explain">{explain(selected)}</p>
      {/if}
      <dl>
        {#each selected.fields as field}
          <dt>{field.name}</dt>
          <dd>{field.value}</dd>
        {/each}
      </dl>
    {:else}
      <p class="empty">Выберите пакет на диаграмме.</p>
    {/if}
  </aside>
</main>
