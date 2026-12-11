<script>
  import Help from './Help.svelte';
  import { settings, setBytesOpen } from './settings.svelte.js';
  import { rowSizeFor, buildRows, byteCounts, bytesNote } from './hex.js';

  let { event } = $props();

  const TITLES = {
    Ethernet: 'Конверт 1 · Ethernet',
    IPv4: 'Конверт 2 · IP',
    UDP: 'UDP',
    TCP: 'TCP',
    ICMP: 'ICMP',
    ARP: 'ARP',
    Payload: 'Содержимое',
    HTTP: 'Содержимое · HTTP (читается!)',
    TLS: 'Содержимое · TLS (зашифровано)'
  };

  const layerClass = (layer) => (layer < 0 ? 'lnone' : `l${layer % 6}`);

  let active = $state(-1);
  let hexWidth = $state(0);
  let probeWidth = $state(0);

  $effect(() => {
    event.id;
    active = -1;
  });

  const open = $derived(settings.bytesOpen ?? settings.level === 'detailed');
  const size = $derived(rowSizeFor(hexWidth, probeWidth / 100));
  const rows = $derived(buildRows(event.hex, event.layers, size));
  const counts = $derived(byteCounts(event.hex, event.layers));
  const toggleBytes = () => setBytesOpen(!open);
</script>

<h3>Слои: конверты друг в друге</h3>
<div class="envelopes">
  {#each event.layers as layer, i}
    <div
      class="layer l{i % 6}"
      class:on={active === i}
      style="margin-left:{i * 10}px"
      role="group"
      onmouseenter={() => (active = i)}
      onmouseleave={() => (active = -1)}
      onfocusin={() => (active = i)}
      onfocusout={() => (active = -1)}>
      <div class="layer-head">
        <strong>{TITLES[layer.name] ?? layer.name}</strong>
        <Help term={layer.name} />
        <span class="range">байты {layer.start}–{layer.end - 1}</span>
      </div>
      {#each layer.fields as f}
        <div class="layer-field">
          <span>{f.name} <Help term={f.name} /></span>
          <code>{f.value}</code>
        </div>
      {/each}
    </div>
  {/each}
</div>

<h3>Байты, как они лежат в проводе</h3>
<button class="bytes-toggle" aria-expanded={open} onclick={toggleBytes}>{open ? 'Скрыть байты' : 'Показать байты'}</button>
<div class="hex-box" bind:clientWidth={hexWidth}>
<span class="ch-probe" bind:clientWidth={probeWidth} aria-hidden="true"></span>
<div class="hex" hidden={!open} aria-label="Шестнадцатеричный дамп пакета" style="--size:{size}">
  <div class="hex-scroll">
    {#each size > 0 ? rows : [] as row}
      <div class="hex-row">
        <span class="offset">{row.offset}</span>
        <span class="hex-bytes">
          {#each row.cells as b}
            <span class="b {layerClass(b.layer)}" class:dim={active !== -1 && active !== b.layer} class:on={active === b.layer}>{b.hex}</span>
          {/each}
        </span>
        <span class="ascii">
          {#each row.cells as b}<span class={layerClass(b.layer)} class:dim={active !== -1 && active !== b.layer} class:on={active === b.layer}>{b.ch}</span>{/each}
        </span>
      </div>
    {/each}
  </div>
  <p class="more">{bytesNote(counts)}</p>
</div>
</div>
