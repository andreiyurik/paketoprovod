<script>
  import Help from './Help.svelte';
  import { settings } from './settings.svelte.js';
  import { buildLetter, segments, tileColor, RANDOM_PRINTABLE_PERCENT } from './letter.js';

  let { event } = $props();

  const letter = $derived(event ? buildLetter(event) : null);
  const detailed = $derived(settings.level === 'detailed');
  const parts = $derived(letter && letter.proto === 'HTTP' ? segments(letter.text, letter.highlights) : []);
  const tiles = $derived(letter?.kind === 'cipher' ? letter.body.slice(0, 256) : []);

  const title = $derived(
    !letter
      ? ''
      : letter.kind === 'cipher'
        ? 'Запечатанный конверт'
        : letter.kind === 'signal'
          ? 'Служебный сигнал'
          : letter.handshake
            ? 'Служебные данные рукопожатия'
            : 'Открытка'
  );

  const recordName = $derived(
    !letter?.header
      ? ''
      : letter.header.contentType === 0x17
        ? detailed
          ? 'application data'
          : 'зашифрованные данные'
        : letter.header.contentTypeName
  );

  const explanation = $derived.by(() => {
    if (!letter || letter.percent === null) return '';
    if (letter.proto === 'HTTP') {
      if (!letter.binary) return detailed ? 'HTTP идёт открытым текстом: любой на пути читает его без ключа.' : 'Почти всё можно прочитать глазами.';
      const how = letter.encoding ? ` (Content-Encoding: ${letter.encoding})` : '';
      return detailed
        ? `Тело не текстовое: двоичные или сжатые данные${how}. Это всё ещё не шифрование: любой на пути может распаковать их.`
        : `Тело двоичное или сжатое${how}. Оно не зашифровано, просто записано не буквами.`;
    }
    if (letter.handshake) {
      return detailed
        ? 'Рукопожатие передаётся открыто, поэтому доля здесь лишь подсчёт ASCII-байт, а не признак шифрования.'
        : 'Рукопожатие не шифруется. Читаемость здесь ни о чём не говорит.';
    }
    return detailed
      ? `Случайные байты попадают в печатаемый диапазон примерно в ${RANDOM_PRINTABLE_PERCENT} % случаев (98 из 256 значений: 0x20–0x7e, \\r, \\n, \\t). Низкая доля намекает на шифрование или сжатие, но это не доказательство.`
      : 'Читать почти нечего: зашифрованное выглядит как случайные символы.';
  });

  const meterScope = $derived(
    !letter
      ? ''
      : letter.proto === 'TLS' && letter.header
        ? `из ${letter.counted} показанных байт, 5 байт заголовка не считаются`
        : `из ${letter.counted} показанных байт`
  );
</script>

{#if letter}
  <h3>Письмо: что внутри</h3>
  <div class="letter" class:sealed={letter.kind === 'cipher'} class:postcard={letter.kind === 'text' || letter.kind === 'mixed'}>
    <div class="letter-head">
      <strong>{title}</strong>
      <Help term="letter" />
    </div>

    {#if letter.header}
      <p class="record">
        Начало записи читается: {recordName}, длина {letter.header.length} Б{settings.level === 'detailed' ? `, в заголовке записи стоит ${letter.header.version} (TLS 1.3 тоже пишет сюда 1.2 для совместимости)` : ''}.
      </p>
    {/if}

    {#if letter.kind === 'cipher'}
      {#if detailed}
        <p class="note-line">В TLS 1.3 так выглядят и данные приложения, и зашифрованная часть рукопожатия после ServerHello: агент их не различает.</p>
      {/if}
      <svg class="noise" viewBox="0 0 128 128" width="128" height="128" aria-hidden="true" focusable="false">
        {#each tiles as byte, i}
          <rect x={(i % 16) * 8} y={Math.floor(i / 16) * 8} width="7" height="7" fill={tileColor(byte)} />
        {/each}
      </svg>
      <p class="legend">Цвет плитки = значение байта, смысла в нём нет.</p>
      <p class="caption">
        <span aria-hidden="true">🔒</span>
        {letter.body.length} байт. Без ключа это шум.
      </p>
      <p class="sr">Зашифрованное содержимое: {letter.body.length} байт, без ключа выглядит как случайный шум.</p>
    {:else if letter.kind === 'signal'}
      <p class="note-line">Короткий служебный сигнал TLS ({letter.body.length} байт). Это не письмо, читать тут нечего.</p>
    {:else if letter.handshake}
      <p class="note-line">Служебные данные рукопожатия, не зашифрованы.</p>
    {/if}

    {#if letter.proto === 'HTTP'}
      <div class="text">{#each parts as part}{#if part.hot}<mark>{part.text}</mark>{:else}{part.text}{/if}{/each}</div>
      {#if letter.highlights.length}
        <p class="warn">Пароль виден всем по дороге.</p>
      {/if}
    {/if}

    {#if letter.moreRecords}
      <p class="note-line">В этом пакете есть ещё записи.</p>
    {/if}

    {#if letter.percent !== null}
      <div class="meter" role="img" aria-label="Читаемых символов: {letter.percent} % {meterScope}">
        <div class="meter-text">Читаемых символов: {letter.percent} %</div>
        <div class="scope">{meterScope}</div>
        <div class="bar"><span style="width:{letter.percent}%"></span></div>
      </div>
      <p class="why">{explanation}</p>
    {/if}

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
    min-height: 300px;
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
  .legend,
  .why,
  .trunc,
  .warn,
  .scope {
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
    height: 160px;
    overflow: auto;
    overflow-wrap: anywhere;
    white-space: pre-wrap;
    border: 1px dashed var(--line);
    border-radius: 6px;
    padding: 6px;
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
  .scope {
    margin: 2px 0 0;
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
