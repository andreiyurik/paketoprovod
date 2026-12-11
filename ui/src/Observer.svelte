<script>
  import Help from './Help.svelte';
  import { settings } from './settings.svelte.js';
  import { summarizeObserver } from './observer.js';

  let { events, lab = null } = $props();

  const summary = $derived(summarizeObserver(events, lab));
  const simple = $derived(settings.level === 'simple');
  const pick = (simpleText, detailedText) => (simple ? simpleText : detailedText);
  const clock = (ts) => new Date(ts).toLocaleTimeString('ru-RU', { hour12: false });
  const postcard = $derived(summary.http.find((item) => item.hasPassword) ?? summary.http[0] ?? null);
  const envelope = $derived(summary.siteGroups.find((site) => site.name) ?? summary.siteGroups[0] ?? null);
  const hasBytes = (site) => site.dataPackets > 0;
  const siteTitle = (site) =>
    site.name ?? (site.unnamed ? `без имени (${site.dstIp})` : `имя скрыто (нет SNI или ECH)${site.dstIp ? `, ${site.dstIp}` : ''}`);
  const connectionsText = (count) => {
    const last = count % 10;
    const word = count % 100 >= 11 && count % 100 <= 14 ? 'соединений' : last === 1 ? 'соединение' : last >= 2 && last <= 4 ? 'соединения' : 'соединений';
    return `${count} ${word}`;
  };
  const versionText = (site) =>
    site.negotiatedVersion ?? (site.offeredVersion ? `предложена ${site.offeredVersion}` : null);
  const sameSite = $derived(!postcard || !envelope || postcard.host === envelope.name);
</script>

<div class="observer">
  <h2>Что видит провайдер <Help term="isp_view" /></h2>

  {#if summary.empty}
    <p class="empty">
      {pick(
        'Пока ничего не поймано. Откройте сайт на телефоне, и здесь появится то, что видно со стороны.',
        'Пока нет ни DNS-запросов, ни TLS, ни HTTP. Откройте сайт на подключённом устройстве: здесь появится то, что видит наблюдатель на пути трафика.'
      )}
    </p>
  {:else}
    <p class="point">
      {pick(
        'В лаборатории «провайдер» это роутер. Настоящий провайдер видит почти то же самое, кроме домашних разговоров внутри сети (ARP, DHCP, пинги соседям).',
        'Точка наблюдения в лаборатории: роутер. Настоящий провайдер видит те же данные после NAT, кроме чисто локального трафика (ARP, DHCP, пинги внутри LAN).'
      )}
      <Help term="nat" />
    </p>

    {#if summary.labProxyReads}
      <div class="alert">
        🎭 {pick(
          'В этом режиме лабораторный прокси посередине читает и содержимое HTTPS. Обычный провайдер так не может.',
          `Лабораторный прокси завершает TLS сам и читает содержимое (режим расшифровки${summary.mitmIssuer ? `, издатель «${summary.mitmIssuer}»` : ''}). Обычный провайдер так не может. В TLS 1.3 сам сертификат зашифрован, поэтому посторонний наблюдатель не увидит и издателя.`
        )}
        <Help term="mitm_observer" />
      </div>
    {/if}

    {#if postcard && envelope}
      <div class="compare" aria-label="Открытка против конверта">
        <div class="card postcard">
          <h3>📮 Открытка (HTTP){#if !sameSite}: {postcard.host ?? 'сайт без Host'}{/if}</h3>
          <p class="note-line">{pick('Читает любой по дороге', 'Всё открытым текстом')}</p>
          <dl>
            <dt>Сайт</dt><dd>{postcard.host ?? 'нет Host'}{postcard.path}</dd>
            {#if postcard.cookie}<dt>Cookie</dt><dd>{postcard.cookie}</dd>{/if}
            {#if postcard.body}<dt>Данные</dt><dd>{postcard.body}</dd>{/if}
          </dl>
        </div>
        <div class="card envelope">
          <h3>✉️ Конверт (HTTPS){#if !sameSite}: {siteTitle(envelope)}{/if}</h3>
          <p class="note-line">{pick('Виден только адрес', 'Видны адрес и размер')}</p>
          <dl>
            <dt>Кому</dt><dd>{siteTitle(envelope)}{envelope.name && envelope.dstIp ? ` (${envelope.dstIp})` : ''}</dd>
            {#if hasBytes(envelope)}<dt>Размер</dt><dd>{envelope.dataPackets} пак., {envelope.dataBytes} Б шифр.</dd>{/if}
            <dt>Внутри</dt><dd>{summary.labProxyReads ? 'скрыто от провайдера, но читает лабораторный прокси' : '🔒 скрыто'}</dd>
          </dl>
        </div>
      </div>
    {/if}

    <section>
      <h3>🔎 {pick('Какие имена спрашивали устройства', 'DNS: какие имена спрашивали устройства')} <Help term="DNS" /></h3>
      {#if summary.dns.length}
        <ul class="rows">
          {#each summary.dns as item}
            <li><b>{item.name}</b><span class="meta">{item.count > 1 ? `×${item.count} · ` : ''}{clock(item.firstTs)}</span></li>
          {/each}
        </ul>
        <p class="small">
          {pick(
            'Пока вопрос идёт открыто, его видно. Приложения и телефон спрашивают имена и сами, в фоне, поэтому это не всегда сайты, которые вы открывали.',
            'Видно, пока DNS не зашифрован. Это запросы всех устройств лаборатории, включая фоновые запросы ОС и приложений. DoH и DoT прячут сам вопрос, но IP-адрес и SNI остаются.'
          )}
          <Help term="doh_dot" />
        </p>
      {:else}
        <p class="small">{pick('DNS-вопросов не было.', 'DNS-запросов в захвате нет (кэш, DoH/DoT или другой резолвер).')}</p>
      {/if}
    </section>

    <section>
      <h3>🔒 {pick('Защищённые сайты', 'TLS: имя сайта (SNI)')} <Help term="sni" /></h3>
      {#if summary.siteGroups.length}
        <ul class="rows">
          {#each summary.siteGroups as site}
            <li>
              <b>{siteTitle(site)}</b>
              <span class="meta">
                {site.dstIp ?? ''}{site.connections > 1 ? ` · ${connectionsText(site.connections)}` : ''}{versionText(site) ? ` · ${versionText(site)}` : ''}
                {#if hasBytes(site)} · {site.dataPackets} пак., {site.dataBytes} Б шифр.{/if}
              </span>
            </li>
          {/each}
        </ul>
        <p class="small">
          {pick(
            'Имя сайта обычно видно, содержимое нет. Байты считаются в обе стороны.',
            'Имя (SNI) видно, если не включён ECH; содержимое Application Data нет. Байты: все зашифрованные записи в обе стороны, в TLS 1.3 сюда входит и часть рукопожатия, это не размер страницы. Адрес, размеры и время видны.'
          )}
          {pick(
            'Панель понимает только TCP. Трафик QUIC (HTTP/3, UDP 443) здесь не разбирается, поэтому пустой список не значит, что шифрованного трафика не было.',
            'Панель разбирает только TCP: QUIC/HTTP/3 (UDP 443) не анализируется, пустой список не доказывает отсутствие шифрованного трафика.'
          )}
        </p>
      {:else}
        <p class="small">{pick('Защищённых соединений не было.', 'ClientHello в захвате нет.')}</p>
      {/if}
    </section>

    <section>
      <h3>📮 {pick('Открытые письма (HTTP)', 'HTTP: открытым текстом')} <Help term="HTTP" /></h3>
      {#if summary.http.length}
        {#each summary.http as item}
          <div class="request">
            <b>{item.method} {item.host ?? ''}{item.path}</b>
            <span class="meta">{clock(item.ts)}</span>
            {#if item.cookie}<div class="line">Cookie: <code>{item.cookie}</code></div>{/if}
            {#each item.form as pair}
              <div class="line" class:secret={pair.secret}>
                {pair.name} = <code>{pair.value}</code>
                {#if pair.secret}<strong> ← {pair.name === 'password' ? 'пароль' : 'секрет'} читается целиком</strong>{/if}
              </div>
            {/each}
            {#if item.body && !item.form.length}<div class="line"><code>{item.body}</code></div>{/if}
          </div>
        {/each}
      {:else}
        <p class="small">{pick('Открытых писем не было.', 'HTTP без шифрования в захвате нет.')}</p>
      {/if}
    </section>

    <section class="hidden-block">
      <h3>🙈 {pick('Что НЕ видно', 'Что наблюдатель не видит')}</h3>
      <p class="small">
        {pick(
          'Что внутри «конвертов» HTTPS: страницы, пароли, переписку. Адрес, размер и время при этом видны.',
          'Содержимое TLS Application Data: страницы, заголовки, пароли. IP-адреса, размеры и время пакетов остаются видны всегда.'
        )}
      </p>
    </section>
  {/if}
</div>

<style>
  .observer {
    display: flex;
    flex-direction: column;
    gap: 0.7rem;
    min-width: 0;
  }
  h2,
  h3 {
    margin: 0;
  }
  h3 {
    font-size: 0.95rem;
  }
  .point,
  .small,
  .note-line {
    margin: 0.3rem 0;
    font-size: 0.85rem;
    color: var(--muted);
    overflow-wrap: anywhere;
  }
  .compare {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(min(100%, 170px), 1fr));
    gap: 0.6rem;
  }
  .card {
    padding: 0.6rem;
    border-radius: 8px;
    border: 1px solid var(--line);
    background: var(--panel);
    min-width: 0;
  }
  .postcard {
    border: 2px dashed var(--c-http);
    background: color-mix(in srgb, var(--c-http) 8%, var(--panel));
  }
  .envelope {
    border: 2px solid var(--c-tls);
    background: color-mix(in srgb, var(--c-tls) 8%, var(--panel));
  }
  dl {
    display: block;
    margin: 0;
    font-size: 0.85rem;
  }
  dt {
    color: var(--muted);
    font-size: 0.75rem;
    margin-top: 0.35rem;
  }
  dd {
    margin: 0;
    overflow-wrap: break-word;
    word-break: normal;
    font-family: ui-monospace, monospace;
  }
  section {
    padding-top: 0.5rem;
    border-top: 1px solid var(--line);
  }
  .rows {
    list-style: none;
    margin: 0.3rem 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 0.25rem;
  }
  .rows li {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    gap: 0.2rem 0.6rem;
    font-size: 0.88rem;
    overflow-wrap: anywhere;
  }
  .meta {
    color: var(--muted);
    font-size: 0.8rem;
  }
  .request {
    margin: 0.35rem 0;
    padding: 0.45rem 0.55rem;
    border-radius: 6px;
    border-left: 3px solid var(--c-http);
    background: color-mix(in srgb, var(--c-http) 8%, transparent);
    font-size: 0.85rem;
    overflow-wrap: anywhere;
  }
  .line {
    margin-top: 0.2rem;
  }
  .secret strong {
    color: var(--c-http);
  }
  code {
    font-family: ui-monospace, monospace;
  }
  .hidden-block {
    border-top: 1px dashed var(--c-tls);
  }
</style>
