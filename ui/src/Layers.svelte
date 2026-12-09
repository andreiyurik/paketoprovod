<script>
  import Help from './Help.svelte';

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

  let active = $state(-1);

  const bytes = $derived(event.hex.match(/../g) ?? []);
  const layerAt = (index) => event.layers.findIndex((l) => index >= l.start && index < l.end);
  const rows = $derived(
    Array.from({ length: Math.ceil(bytes.length / 16) }, (_, row) =>
      bytes.slice(row * 16, row * 16 + 16).map((hex, col) => {
        const index = row * 16 + col;
        const code = parseInt(hex, 16);
        return { hex, layer: layerAt(index), ch: code >= 32 && code < 127 ? String.fromCharCode(code) : '·' };
      })
    )
  );
  const truncated = $derived(event.layers.length > 0 && event.layers.at(-1).end > bytes.length);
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
<div class="hex" aria-label="Шестнадцатеричный дамп пакета">
  {#each rows as row, r}
    <div class="hex-row">
      <span class="offset">{(r * 16).toString(16).padStart(4, '0')}</span>
      <span class="hex-bytes">
        {#each row as b}
          <span class="b l{b.layer % 6}" class:dim={active !== -1 && active !== b.layer} class:on={active === b.layer}>{b.hex}</span>
        {/each}
      </span>
      <span class="ascii">
        {#each row as b}<span class="l{b.layer % 6}" class:dim={active !== -1 && active !== b.layer}>{b.ch}</span>{/each}
      </span>
    </div>
  {/each}
  {#if truncated}<p class="more">… показаны первые 256 байт</p>{/if}
</div>
