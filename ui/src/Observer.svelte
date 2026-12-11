<script>
  import Help from './Help.svelte';
  import { settings } from './settings.svelte.js';
  import { summarizeObserver } from './observer.js';

  let { events } = $props();

  const summary = $derived(summarizeObserver(events));
  const simple = $derived(settings.level === 'simple');
  const pick = (simpleText, detailedText) => (simple ? simpleText : detailedText);
  const clock = (ts) => new Date(ts).toLocaleTimeString('ru-RU', { hour12: false });
  const postcard = $derived(summary.http.find((item) => item.hasPassword) ?? summary.http[0] ?? null);
  const envelope = $derived(summary.sites[0] ?? null);
  const hasBytes = (site) => site.dataPackets > 0;
</script>

<div class="observer">
  <h2>Что видит провайдер <Help term="isp_view" /></h2>

  {#if summary.empty}
    <p class="empty">
      {pick(
        'Пока тихо: провайдеру нечего подглядывать. Откройте сайт на телефоне, и здесь появится всё, что о вас видно со стороны.',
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

    {#if summary.mitmIssuer}
      <div class="alert">
        🎭 {pick(
          'Здесь посередине стоит лабораторный прокси. Сертификат подписан Lab CA, значит прокси читает содержимое HTTPS. Это не то, что увидел бы обычный провайдер.',
          `Сертификат выдан «${summary.mitmIssuer}»: лабораторный прокси завершает TLS сам и читает содержимое. Обычный провайдер так не может, это следствие режима MITM.`
        )}
        <Help term="mitm_observer" />
      </div>
    {/if}

    {#if postcard && envelope}
      <div class="compare" aria-label="Открытка против конверта">
        <div class="card postcard">
          <h3>📮 Открытка (HTTP)</h3>
          <p class="note-line">{pick('Читает любой по дороге', 'Всё открытым текстом')}</p>
          <dl>
            <dt>Сайт</dt><dd>{postcard.host ?? 'нет Host'}{postcard.path}</dd>
            {#if postcard.cookie}<dt>Cookie</dt><dd>{postcard.cookie}</dd>{/if}
            {#if postcard.body}<dt>Данные</dt><dd>{postcard.body}</dd>{/if}
          </dl>
        </div>
        <div class="card envelope">
          <h3>✉️ Конверт (HTTPS)</h3>
          <p class="note-line">{pick('Виден только адрес', 'Видны адрес и размер')}</p>
          <dl>
            <dt>Кому</dt><dd>{envelope.name}{envelope.dstIp ? ` (${envelope.dstIp})` : ''}</dd>
            {#if hasBytes(envelope)}<dt>Размер</dt><dd>{envelope.dataPackets} пакетов, {envelope.dataBytes} Б</dd>{/if}
            <dt>Внутри</dt><dd>{envelope.mitm ? 'скрыто от провайдера, но читает прокси' : '🔒 скрыто'}</dd>
          </dl>
        </div>
      </div>
    {/if}

    <section>
      <h3>🔎 {pick('Какие сайты вы искали', 'DNS: имена, которые вы спрашивали')} <Help term="DNS" /></h3>
      {#if summary.dns.length}
        <ul class="rows">
          {#each summary.dns as item}
            <li><b>{item.name}</b><span class="meta">{item.count > 1 ? `×${item.count} · ` : ''}{clock(item.firstTs)}</span></li>
          {/each}
        </ul>
        <p class="small">
          {pick(
            'Провайдер знает, какие сайты вы искали, пока вопрос идёт открыто.',
            'Видно, пока DNS не зашифрован. DoH и DoT прячут сам вопрос, но IP-адрес и SNI остаются.'
          )}
          <Help term="doh_dot" />
        </p>
      {:else}
        <p class="small">{pick('DNS-вопросов не было.', 'DNS-запросов в захвате нет (кэш, DoH/DoT или другой резолвер).')}</p>
      {/if}
    </section>

    <section>
      <h3>🔒 {pick('Защищённые сайты', 'TLS: имя сайта (SNI)')} <Help term="sni" /></h3>
      {#if summary.sites.length}
        <ul class="rows">
          {#each summary.sites as site}
            <li>
              <b>{site.name}</b>
              <span class="meta">
                {site.dstIp ?? ''}{site.version ? ` · ${site.version}` : ''}
                {#if hasBytes(site)} · {site.dataPackets} пак., {site.dataBytes} Б{/if}
              </span>
            </li>
          {/each}
        </ul>
        <p class="small">
          {pick(
            'Имя сайта видно, содержимое нет.',
            'Имя видно, содержимое Application Data нет. Адрес, размеры и время видны всегда.'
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
          'Что внутри «конвертов» HTTPS: страницы, пароли, переписку. Но адрес, размер и время видны всегда.',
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
    grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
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
    display: grid;
    grid-template-columns: auto 1fr;
    gap: 0.2rem 0.5rem;
    margin: 0;
    font-size: 0.85rem;
  }
  dt {
    color: var(--muted);
  }
  dd {
    margin: 0;
    overflow-wrap: anywhere;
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
