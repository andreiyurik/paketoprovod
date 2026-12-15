<script>
  import { MISSIONS, eventsForStep } from './missions.js';
  import { settings, task } from './settings.svelte.js';
  import { progress, currentStep, isDone, isEarned, advance, resetMission, resetAll } from './progress.svelte.js';
  import { evictedOnly } from './pins.js';
  import { eventMatchesFocus } from './kinds.js';
  import { rankFor, earnedCount, nextMissionId } from './rank.js';

  let { events, live, pinned, lab, onfocus, onopen } = $props();

  let openId = $state(null);
  let answer = $state('');
  let feedback = $state(null);
  let hintsShown = $state(0);
  let celebrate = $state(false);

  const missionIds = MISSIONS.map((m) => m.id);
  const earned = $derived(earnedCount(progress, missionIds));
  const rank = $derived(rankFor(earned));
  const recommendedId = $derived(nextMissionId(progress, missionIds));
  const followingMission = $derived(mission ? MISSIONS.slice(MISSIONS.indexOf(mission) + 1).find((m) => !isDone(m.id)) ?? MISSIONS.find((m) => m.id !== mission.id && !isDone(m.id)) ?? null : null);
  const lastWhy = $derived(mission ? mission.steps.at(-1)?.why ?? null : null);

  const mission = $derived(MISSIONS.find((m) => m.id === openId) ?? null);
  const stepIndex = $derived(mission ? currentStep(mission.id) : 0);
  const done = $derived(mission ? isDone(mission.id) : false);
  const step = $derived(mission && !done ? mission.steps[stepIndex] : null);

  const options = $derived(step?.kind === 'choice' ? step.options(events) : null);

  const matchesFocus = (e) => eventMatchesFocus(e, step?.focus);
  const pinnedFocus = $derived.by(() => {
    if (!step?.focus || step.recent) return null;
    const old = evictedOnly(pinned, live).filter(matchesFocus);
    if (old.length === 0 || live.some(matchesFocus)) return null;
    return old.at(-1);
  });

  $effect(() => {
    onfocus(step?.focus ?? null);
    task.title = mission && step ? `${mission.icon} ${mission.title}` : '';
    task.text = step ? step.text : '';
  });

  $effect(() => {
    if (!mission || done || !step || step.kind !== 'observe') return;
    if (step.done(eventsForStep(step, live, events), lab)) {
      finishStep(false);
    }
  });

  function resetStepUi() {
    answer = '';
    feedback = null;
    hintsShown = 0;
  }

  function finishStep(skipped) {
    advance(mission.id, mission.steps.length, skipped);
    celebrate = isEarned(mission.id) && isDone(mission.id);
    resetStepUi();
  }

  function open(id) {
    openId = id;
    celebrate = false;
    resetStepUi();
  }

  function normalize(value) {
    return String(value ?? '').trim().toLowerCase().replace(/\.$/, '').replace(/\s+/g, ' ');
  }

  function check(value) {
    const expected = step.kind === 'choice' ? step.correct(events) : step.expected(events);
    const accepted = Array.isArray(expected) ? expected : expected == null ? [] : [expected];
    if (accepted.length === 0) {
      feedback = { kind: 'pending', text: 'Пока нет данных. Дождитесь нужных пакетов на диаграмме.' };
      return;
    }
    if (accepted.some((item) => normalize(value) === normalize(item))) {
      feedback = { kind: 'ok', text: step.why };
    } else {
      feedback = { kind: 'bad', text: 'Не совсем. Возьмите подсказку или посмотрите на подсвеченный пакет.' };
    }
  }

  function next() {
    finishStep(false);
  }

  function skip() {
    finishStep(true);
  }

  function restart() {
    resetMission(mission.id);
    celebrate = false;
    resetStepUi();
  }

  const answerKey = $derived.by(() => {
    if (!settings.teacher || !step || step.kind === 'observe') return null;
    return step.kind === 'choice' ? step.correct(events) : step.expected(events);
  });

  const dots = (m) => m.steps.map((_, i) => (isDone(m.id) || i < currentStep(m.id) ? 'done' : i === currentStep(m.id) ? 'now' : ''));
</script>

{#if !mission}
  <div class="rank-box">
    <div class="rank-line">
      <span class="rank-name">{rank.name}</span>
      <span class="rank-count">{earned} из {MISSIONS.length}</span>
    </div>
    <div class="bar" role="progressbar" aria-label="Пройдено миссий" aria-valuemin="0" aria-valuemax={MISSIONS.length} aria-valuenow={earned}>
      <i style="width:{(earned / MISSIONS.length) * 100}%"></i>
    </div>
  </div>
  <p class="lead">Выберите миссию. Задания проверяются по настоящему трафику вашего устройства, поэтому ответы не выучить, их надо найти.</p>
  <div class="mission-list">
    {#each MISSIONS as m}
      <button class="mission-card" class:recommended={m.id === recommendedId} onclick={() => open(m.id)}>
        <span class="mission-icon" class:locked={!isDone(m.id)}>{m.icon}</span>
        <span class="mission-body">
          <strong>
            {m.title}
            {#if isEarned(m.id)}<span class="badge earned">Значок получен</span>
            {:else if isDone(m.id)}<span class="badge">Пройдена</span>
            {:else if m.id === recommendedId}<span class="badge next">Следующая</span>{/if}
          </strong>
          <small>{m.summary}</small>
          <small class="state">
            {#if isDone(m.id)}Все шаги позади
            {:else if currentStep(m.id) > 0}Шаг {currentStep(m.id) + 1} из {m.steps.length}
            {:else}Не начата · {m.steps.length} шагов{/if}
          </small>
          <span class="dots">
            {#each dots(m) as d}<i class={d}></i>{/each}
          </span>
        </span>
      </button>
    {/each}
  </div>
  {#if settings.teacher}
    <button class="link" onclick={resetAll}>Сбросить прогресс всех миссий на этом устройстве</button>
  {/if}
{:else}
  <button class="back" onclick={() => (openId = null)}>← Все миссии</button>
  <h2 class="mission-title">{mission.icon} {mission.title}</h2>
  <p class="story">{mission.story[settings.level]}</p>

  {#if done}
    {#if isEarned(mission.id)}
      <div class="reward" class:celebrate>
        {#if celebrate}
          <span class="confetti" aria-hidden="true">
            {#each Array(12) as _, i}<i style="--i:{i}"></i>{/each}
          </span>
        {/if}
        <span class="reward-badge" aria-hidden="true">{mission.icon}</span>
        <strong>Значок получен: {mission.title}</strong>
        <p class="know-title">Теперь вы знаете</p>
        <p>{mission.summary}</p>
        {#if lastWhy}<p class="muted-line">{lastWhy}</p>{/if}
        <p class="muted-line">Ваш ранг: {rank.name}, пройдено {earned} из {MISSIONS.length}.</p>
      </div>
    {:else}
      <div class="feedback ok">
        <strong>Миссия пройдена с помощью учителя.</strong>
        <p>Часть шагов учитель пропустил, поэтому значок пока не выдан. Пройдите миссию ещё раз сами, и он ваш.</p>
      </div>
    {/if}
    {#if followingMission}
      <button class="primary" onclick={() => open(followingMission.id)}>Следующая миссия: {followingMission.icon} {followingMission.title}</button>
    {/if}
    <button onclick={restart}>Пройти ещё раз</button>
  {:else if step}
    <p class="progress-line">
      Шаг {stepIndex + 1} из {mission.steps.length}
      <span class="dots" aria-hidden="true">
        {#each dots(mission) as d}<i class={d}></i>{/each}
      </span>
    </p>
    <p class="task">{step.text}</p>
    {#if pinnedFocus}
      <p class="pinned-note">
        Этот пакет уже ушёл с экрана, но ответ сохранён.
        <button class="link" onclick={() => onopen(pinnedFocus)}>Открыть пакет</button>
      </p>
    {/if}

    {#if step.kind === 'observe'}
      <p class="waiting">Ждём события…</p>
    {:else}
      {#if step.kind === 'text'}
        <form
          onsubmit={(e) => {
            e.preventDefault();
            check(answer);
          }}>
          <input bind:value={answer} placeholder="Ваш ответ" autocomplete="off" />
          <button type="submit">Проверить</button>
        </form>
      {:else if options}
        <div class="choices">
          {#each options as option}
            <button class="choice" onclick={() => check(option)}>{option}</button>
          {/each}
        </div>
      {:else}
        <p class="waiting">Ждём пакеты, чтобы подготовить варианты…</p>
      {/if}

      {#if settings.teacher}
        <div class="teacher-key">
          <strong>Для учителя:</strong>
          {(Array.isArray(answerKey) ? answerKey.join(' / ') : answerKey) || 'ответ появится, когда в сети будут нужные пакеты'}
          <button class="link" onclick={skip}>Пропустить шаг</button>
        </div>
      {/if}

      {#if step.hints}
        <div class="hints">
          {#each step.hints.slice(0, hintsShown) as hint, i}
            <p>Подсказка {i + 1}: {hint}</p>
          {/each}
          {#if hintsShown < step.hints.length}
            <button class="link" onclick={() => hintsShown++}>Подсказка</button>
          {/if}
        </div>
      {/if}

      {#if feedback}
        <div class="feedback {feedback.kind}">
          <p>{feedback.text}</p>
          {#if feedback.kind === 'ok'}
            <button onclick={next}>Дальше</button>
          {/if}
        </div>
      {/if}
    {/if}
  {/if}
{/if}

<style>
  .pinned-note {
    color: var(--muted);
    font-size: 0.85rem;
  }
  .rank-box {
    margin-bottom: 10px;
    padding: 10px;
    border: 1px solid var(--line);
    border-radius: 10px;
    background: var(--panel);
  }
  .rank-line {
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    gap: 8px;
    margin-bottom: 6px;
  }
  .rank-name {
    font-weight: 700;
  }
  .rank-count {
    color: var(--muted);
    font-size: 0.85rem;
  }
  .bar {
    height: 8px;
    border-radius: 4px;
    background: var(--line);
    overflow: hidden;
  }
  .bar i {
    display: block;
    height: 100%;
    background: var(--c-dns);
    transition: width 0.5s ease;
  }
  .mission-card.recommended {
    border-color: var(--c-dhcp);
    box-shadow: 0 0 0 2px var(--c-dhcp);
  }
  .mission-icon.locked {
    filter: grayscale(1);
    opacity: 0.6;
  }
  .badge {
    display: inline-block;
    margin-left: 6px;
    padding: 1px 7px;
    border: 1px solid var(--line);
    border-radius: 999px;
    color: var(--muted);
    font-size: 0.72rem;
    font-weight: 600;
    vertical-align: middle;
  }
  .badge.earned {
    border-color: var(--c-dns);
    color: var(--c-dns);
  }
  .badge.next {
    border-color: var(--c-dhcp);
    color: var(--c-dhcp);
  }
  .state {
    display: block;
    margin-top: 2px;
  }
  .progress-line .dots {
    display: inline-flex;
    margin-left: 8px;
    vertical-align: middle;
  }
  .primary {
    --primary-bg: #1f5fae;
    --primary-fg: #fff;
    margin-right: 8px;
    margin-bottom: 8px;
    border-color: var(--primary-bg);
    background: var(--primary-bg);
    color: var(--primary-fg);
    font-weight: 600;
  }
  .reward {
    position: relative;
    margin: 12px 0;
    padding: 16px 12px;
    border: 2px solid var(--c-dns);
    border-radius: 12px;
    background: var(--panel);
    text-align: center;
    overflow: hidden;
  }
  .reward p {
    margin: 6px 0 0;
  }
  .know-title {
    font-weight: 600;
  }
  .muted-line {
    color: var(--muted);
    font-size: 0.85rem;
  }
  .reward-badge {
    display: block;
    font-size: 3rem;
    line-height: 1.2;
  }
  .reward.celebrate .reward-badge {
    animation: pop 0.6s cubic-bezier(0.2, 1.6, 0.4, 1);
  }
  .confetti {
    position: absolute;
    top: 40px;
    left: 50%;
    pointer-events: none;
  }
  .confetti i {
    position: absolute;
    width: 8px;
    height: 8px;
    border-radius: 2px;
    background: hsl(calc(var(--i) * 30) 80% 55%);
    animation: burst 1.1s ease-out forwards;
    transform: rotate(calc(var(--i) * 30deg)) translateY(0);
  }
  @keyframes pop {
    from { transform: scale(0.2) rotate(-20deg); opacity: 0; }
  }
  @keyframes burst {
    to {
      transform: rotate(calc(var(--i) * 30deg)) translateY(-90px);
      opacity: 0;
    }
  }
  @media (prefers-reduced-motion: reduce) {
    .reward.celebrate .reward-badge,
    .confetti i {
      animation: none;
    }
    .confetti {
      display: none;
    }
    .bar i {
      transition: none;
    }
  }
</style>
