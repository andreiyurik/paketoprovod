<script>
  import Help from './Help.svelte';
  import { settings } from './settings.svelte.js';
  import { buildLetter, textLines, passwordValues, tileColor, RANDOM_PRINTABLE_PERCENT } from './letter.js';

  let { event } = $props();

  const letter = $derived(event ? buildLetter(event) : null);
  const secrets = $derived(event ? passwordValues(event) : []);
  const lines = $derived(letter && letter.kind !== 'cipher' ? textLines(letter.body) : []);
  const tiles = $derived(letter?.kind === 'cipher' ? letter.body.slice(0, 256) : []);

  function pieces(line) {
    const found = secrets.filter((s) => s && line.includes(s));
    if (!found.length) return [{ text: line, hot: false }];
    const result = [];
    let rest = line;
    while (rest) {
      const hits = found.map((s) => [rest.indexOf(s), s]).filter(([i]) => i >= 0);
      if (!hits.length) {
        result.push({ text: rest, hot: false });
        break;
      }
      const [index, secret] = hits.sort((a, b) => a[0] - b[0])[0];
      if (index > 0) result.push({ text: rest.slice(0, index), hot: false });
      result.push({ text: secret, hot: true });
      rest = rest.slice(index + secret.length);
    }
    return result;
  }

  const title = $derived(
    letter?.kind === 'cipher'
      ? 'Запечатанный конверт'
      : letter?.handshake
        ? 'Служебные данные рукопожатия'
        : 'Открытка'
  );
</script>

{#if letter}
  <h3>Письмо: что внутри</h3>
  <div class="letter" class:sealed={letter.kind === 'cipher'} class:postcard={letter.kind !== 'cipher'}>
    <div class="letter-head">
      <strong>{title}</strong>
      <Help term="letter" />
    </div>

    {#if letter.header}
      <p class="record">
        Начало записи читается: {letter.header.contentTypeName}, {letter.header.version}, длина {letter.header.length} Б.
      </p>
    {/if}

    {#if letter.handshake}
      <p class="note-line">Служебные данные рукопожатия, не зашифрованы.</p>
    {/if}

    {#if letter.kind === 'cipher'}
      <svg class="noise" viewBox="0 0 128 128" width="128" height="128" aria-hidden="true" focusable="false">
        {#each tiles as byte, i}
          <rect x={(i % 16) * 8} y={Math.floor(i / 16) * 8} width="7" height="7" fill={tileColor(byte)} />
        {/each}
      </svg>
      <p class="caption">
        <span aria-hidden="true">🔒</span>
        {letter.body.length} байт. Без ключа это шум.
      </p>
      <p class="sr">Зашифрованное содержимое: {letter.body.length} байт, без ключа выглядит как случайный шум.</p>
    {:else}
      <div class="text">
        {#each lines as line}
          <div class="line">{#each pieces(line) as part}{#if part.hot}<mark>{part.text}</mark>{:else}{part.text}{/if}{/each}</div>
        {/each}
      </div>
      {#if secrets.length}
        <p class="warn">Пароль виден всем по дороге.</p>
      {/if}
    {/if}

    <div class="meter" role="img" aria-label="Читаемых символов: {letter.percent} %">
      <div class="meter-text">Читаемых символов: {letter.percent} %</div>
      <div class="bar"><span style="width:{letter.percent}%"></span></div>
    </div>
    <p class="why">
      {#if settings.level === 'simple'}
        {#if letter.percent >= 90}
          Почти всё можно прочитать глазами.
        {:else if letter.percent >= 60}
          Часть читается, часть нет.
        {:else}
          Читать почти нечего: похоже на шум.
        {/if}
      {:else}
        Случайные байты попадают в печатаемый диапазон примерно в {RANDOM_PRINTABLE_PERCENT} % случаев (98 из 256 значений:
        0x20–0x7e, \r, \n, \t). Низкая доля намекает на шифрование или сжатие, но это не доказательство.
      {/if}
    </p>

    {#if letter.truncated}
      <p class="trunc">Показано {letter.capturedLength} из {letter.realLength} байт.</p>
    {/if}
  </div>
{/if}

<style>
  .letter {
    border: 1px solid var(--line);
    border-radius: 8px;
    padding: 10px;
    background: var(--panel);
    margin-bottom: 12px;
    min-width: 0;
    position: relative;
  }
  .postcard {
    border-left: 4px solid var(--c-http);
  }
  .sealed {
    border-left: 4px solid var(--c-tls);
  }
  .letter-head {
    display: flex;
    align-items: center;
    gap: 6px;
    margin-bottom: 6px;
  }
  .record,
  .note-line,
  .caption,
  .why,
  .trunc,
  .warn {
    margin: 6px 0;
    font-size: 12px;
    color: var(--muted);
    overflow-wrap: anywhere;
  }
  .warn {
    color: var(--c-http);
    font-weight: 600;
  }
  .text {
    font-family: ui-monospace, monospace;
    font-size: 12px;
    line-height: 1.4;
    color: var(--text);
    max-height: 160px;
    overflow: auto;
    overflow-wrap: anywhere;
    white-space: pre-wrap;
    border: 1px dashed var(--line);
    border-radius: 6px;
    padding: 6px;
  }
  .line {
    min-height: 1.4em;
  }
  mark {
    background: var(--c-http);
    color: #fff;
    border-radius: 3px;
    padding: 0 2px;
  }
  .noise {
    display: block;
    width: 128px;
    height: 128px;
    max-width: 100%;
    border-radius: 4px;
    background: var(--bg);
  }
  .caption {
    color: var(--text);
  }
  .sr {
    position: absolute;
    width: 1px;
    height: 1px;
    overflow: hidden;
    clip-path: inset(50%);
    white-space: nowrap;
  }
  .meter-text {
    font-size: 12px;
    color: var(--text);
    margin-top: 8px;
  }
  .bar {
    height: 6px;
    border-radius: 3px;
    background: var(--line);
    overflow: hidden;
    margin-top: 4px;
  }
  .bar span {
    display: block;
    height: 100%;
    background: var(--muted);
  }
</style>
