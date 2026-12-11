<script>
  import { MISSIONS } from './missions.js';
  import { settings, task } from './settings.svelte.js';
  import { progress, currentStep, isDone, advance, resetMission, resetAll } from './progress.svelte.js';

  let { events, lab, onfocus } = $props();

  let openId = $state(null);
  let answer = $state('');
  let feedback = $state(null);
  let hintsShown = $state(0);

  const mission = $derived(MISSIONS.find((m) => m.id === openId) ?? null);
  const stepIndex = $derived(mission ? currentStep(mission.id) : 0);
  const done = $derived(mission ? isDone(mission.id) : false);
  const step = $derived(mission && !done ? mission.steps[stepIndex] : null);

  const options = $derived(step?.kind === 'choice' ? step.options(events) : null);

  $effect(() => {
    onfocus(step?.focus ?? null);
    task.title = mission && step ? `${mission.icon} ${mission.title}` : '';
    task.text = step ? step.text : '';
  });

  $effect(() => {
    if (!mission || done || !step || step.kind !== 'observe') return;
    if (step.done(events, lab)) {
      advance(mission.id, mission.steps.length);
      resetStepUi();
    }
  });

  function resetStepUi() {
    answer = '';
    feedback = null;
    hintsShown = 0;
  }

  function open(id) {
    openId = id;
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
    advance(mission.id, mission.steps.length);
    resetStepUi();
  }

  function restart() {
    resetMission(mission.id);
    resetStepUi();
  }

  const answerKey = $derived.by(() => {
    if (!settings.teacher || !step || step.kind === 'observe') return null;
    return step.kind === 'choice' ? step.correct(events) : step.expected(events);
  });

  const dots = (m) => m.steps.map((_, i) => (isDone(m.id) || i < currentStep(m.id) ? 'done' : i === currentStep(m.id) ? 'now' : ''));
</script>

{#if !mission}
  <p class="lead">Выберите миссию. Задания проверяются по настоящему трафику вашего устройства, поэтому ответы не выучить, их надо найти.</p>
  <div class="mission-list">
    {#each MISSIONS as m}
      <button class="mission-card" onclick={() => open(m.id)}>
        <span class="mission-icon">{m.icon}</span>
        <span class="mission-body">
          <strong>{m.title}{isDone(m.id) ? ' ✓' : ''}</strong>
          <small>{m.summary}</small>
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
    <div class="feedback ok">
      <strong>Миссия пройдена!</strong>
      <p>Вы разобрались сами, глядя на настоящие пакеты.</p>
    </div>
    <button onclick={restart}>Пройти ещё раз</button>
  {:else if step}
    <p class="progress-line">Шаг {stepIndex + 1} из {mission.steps.length}</p>
    <p class="task">{step.text}</p>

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
          <button class="link" onclick={next}>Пропустить шаг</button>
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
