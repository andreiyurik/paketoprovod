<script>
  import Help from './Help.svelte';

  let { stream } = $props();

  const PRESETS = [
    { name: 'Идеально', delay: 0, jitter: 0, loss: 0 },
    { name: 'Плохой Wi-Fi', delay: 40, jitter: 30, loss: 5 },
    { name: 'Мобильная сеть', delay: 100, jitter: 50, loss: 2 },
    { name: 'Спутник', delay: 600, jitter: 40, loss: 1 }
  ];
  const MODES = [
    ['passive', 'Пассив'],
    ['mitm', 'Расшифровка'],
    ['stop', 'Стоп']
  ];

  const lab = $derived(stream.state.lab);

  let delay = $state(0);
  let jitter = $state(0);
  let loss = $state(0);
  let timer;
  let confirming = $state(false);
  let agreed = $state(false);
  let password = $state('');
  const locked = $derived(lab.auth_required && !stream.state.hasToken);
  const blocked = $derived(!lab.control || locked);

  async function submitPassword(event) {
    event.preventDefault();
    await stream.login(password);
    password = '';
  }

  function chooseMode(mode) {
    if (mode === 'mitm' && lab.mode !== 'mitm') {
      confirming = true;
      agreed = false;
      return;
    }
    confirming = false;
    stream.setMode(mode);
  }

  function confirmMitm() {
    confirming = false;
    stream.setMode('mitm', true);
  }

  $effect(() => {
    delay = lab.chaos.delay;
    jitter = lab.chaos.jitter;
    loss = lab.chaos.loss;
  });

  function send() {
    clearTimeout(timer);
    timer = setTimeout(() => stream.setChaos({ delay: +delay, jitter: +jitter, loss: +loss }), 250);
  }

  function preset(p) {
    delay = p.delay;
    jitter = p.jitter;
    loss = p.loss;
    stream.setChaos({ delay, jitter, loss });
  }
</script>

<div class="controls">
  {#if lab.simulated}
    <p class="badge">Симуляция: изменения влияют на демо-сценарий</p>
  {:else if !lab.control}
    <p class="badge warn">Управление выключено. Запустите агент с <code>--control</code>.</p>
  {/if}

  {#if lab.auth_required && lab.control}
    {#if stream.state.hasToken}
      <p class="badge">Пароль учителя принят <button onclick={() => stream.logout()}>Выйти</button></p>
    {:else}
      <form class="teacher" onsubmit={submitPassword}>
        <label>
          Пароль учителя
          <input type="password" autocomplete="off" bind:value={password} />
        </label>
        <button disabled={!password.trim()}>Войти</button>
        <small>Без пароля всё можно смотреть и проходить миссии, но режимы и порчу сети включает учитель. Пароль лежит на роутере в файле /etc/paketoprovod/api_token. Миссиям с «хаосом» или расшифровкой попросите помощи у учителя.</small>
      </form>
    {/if}
  {/if}

  <h3>Режим лаборатории</h3>
  <div class="segmented">
    {#each MODES as [mode, title]}
      <span class="seg">
        <button class:active={lab.mode === mode} disabled={blocked} onclick={() => chooseMode(mode)}>{title}</button>
        <Help term="mode_{mode}" />
      </span>
    {/each}
  </div>

  {#if lab.control_error}
    <p class="badge warn">Управление недоступно: {lab.control_error}</p>
  {/if}
  {#if lab.degraded}
    <p class="badge warn">Прокси расшифровки не отвечает или не проверен: HTTPS у подключённых устройств может не работать. Переключитесь в «Пассив».</p>
  {/if}
  {#if lab.chaos_unknown}
    <p class="badge warn">Параметры задержки и потерь на роутере неизвестны: они заданы не через агент. Нажмите пресет «Идеально», чтобы сбросить.</p>
  {/if}

  {#if confirming}
    <div class="alert">
      <p><strong>Расшифровка трафика.</strong> Лаборатория подставит свой сертификат и сможет читать защищённый трафик подключённых устройств. Используйте только для своих устройств в учебной сети.</p>
      <label class="agree">
        <input type="checkbox" bind:checked={agreed} />
        Это моё устройство, и я понимаю, что трафик будет расшифрован
      </label>
      <div class="presets">
        <button disabled={!agreed} onclick={confirmMitm}>Включить</button>
        <button onclick={() => (confirming = false)}>Отмена</button>
      </div>
    </div>
  {/if}

  <h3>Испортить сеть</h3>
  <div class="presets">
    {#each PRESETS as p}
      <button disabled={blocked} onclick={() => preset(p)}>{p.name}</button>
    {/each}
  </div>

  <label>
    <span class="slider-head">Задержка <Help term="delay" /><output>{delay} мс</output></span>
    <input type="range" min="0" max="1000" step="10" bind:value={delay} oninput={send} disabled={blocked} />
  </label>
  <label>
    <span class="slider-head">Джиттер <Help term="jitter" /><output>±{jitter} мс</output></span>
    <input type="range" min="0" max="300" step="5" bind:value={jitter} oninput={send} disabled={blocked} />
  </label>
  <label>
    <span class="slider-head">Потери <Help term="loss" /><output>{loss} %</output></span>
    <input type="range" min="0" max="30" step="1" bind:value={loss} oninput={send} disabled={blocked} />
  </label>

  {#if stream.state.error}
    <p class="badge warn">{stream.state.error}</p>
  {/if}
</div>
