<script>
  import { onMount } from 'svelte';
  import { settings, setLevel } from './settings.svelte.js';

  let { onclose, onmissions } = $props();

  let dialog = $state();

  const steps = [
    { icon: '✉️', text: 'Стрелки на экране — это письма, которые устройства шлют друг другу по сети.' },
    { icon: '👆', text: 'Нажмите на стрелку, и письмо раскроется: кто писал, кому и что внутри.' },
    { icon: '🕵️', text: 'Миссии — задания сыщика. Они проверяются по вашему настоящему трафику, так что ответы не выучить, их надо найти.' }
  ];

  onMount(() => {
    const previouslyFocused = document.activeElement;
    dialog.querySelector('button').focus();
    window.addEventListener('keydown', onkeydown);
    return () => {
      window.removeEventListener('keydown', onkeydown);
      previouslyFocused?.focus?.();
    };
  });

  function finish() {
    try {
      localStorage.setItem('paketoprovod.welcomed', '1');
    } catch {
      onclose();
      return;
    }
    onclose();
  }

  function start() {
    onmissions();
    finish();
  }

  function onkeydown(event) {
    if (event.key === 'Escape') {
      event.preventDefault();
      finish();
      return;
    }
    if (event.key !== 'Tab') return;
    const focusable = [...dialog.querySelectorAll('button')];
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    const outside = !dialog.contains(document.activeElement) || document.activeElement === dialog;
    if (outside) {
      event.preventDefault();
      (event.shiftKey ? last : first).focus();
    } else if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  }
</script>

<div class="backdrop" role="presentation">
  <div class="welcome" role="dialog" aria-modal="true" aria-labelledby="welcome-title" tabindex="-1" bind:this={dialog}>
    <h2 id="welcome-title">Добро пожаловать в Пакетопровод</h2>
    <ol>
      {#each steps as s}
        <li><span class="ico" aria-hidden="true">{s.icon}</span><span>{s.text}</span></li>
      {/each}
    </ol>
    <fieldset>
      <legend>Кто вы?</legend>
      <button class:on={settings.level === 'simple'} aria-pressed={settings.level === 'simple'} onclick={() => setLevel('simple')}>Я только начинаю</button>
      <button class:on={settings.level === 'detailed'} aria-pressed={settings.level === 'detailed'} onclick={() => setLevel('detailed')}>Я изучаю сети</button>
    </fieldset>
    <div class="actions">
      <button class="primary" onclick={start}>К первой миссии</button>
      <button class="link" onclick={finish}>Просто посмотреть</button>
    </div>
  </div>
</div>

<style>
  .backdrop {
    position: fixed;
    inset: 0;
    z-index: 100;
    display: grid;
    place-items: center;
    padding: 12px;
    background: rgba(0, 0, 0, 0.55);
    animation: fade 0.2s ease-out;
  }
  .welcome {
    --primary-bg: #1f5fae;
    --primary-fg: #fff;
    width: min(480px, 100%);
    max-height: 100%;
    overflow-y: auto;
    padding: 20px;
    border: 1px solid var(--line);
    border-radius: 12px;
    background: var(--panel);
    color: var(--text);
    animation: rise 0.25s ease-out;
  }
  h2 {
    margin: 0 0 12px;
    font-size: 1.2rem;
  }
  ol {
    margin: 0 0 14px;
    padding: 0;
    list-style: none;
    display: grid;
    gap: 10px;
  }
  li {
    display: flex;
    gap: 10px;
    align-items: flex-start;
    line-height: 1.4;
  }
  .ico {
    font-size: 1.5rem;
  }
  fieldset {
    margin: 0 0 14px;
    padding: 8px 10px 10px;
    border: 1px solid var(--line);
    border-radius: 8px;
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
  }
  legend {
    padding: 0 6px;
    color: var(--muted);
  }
  fieldset button.on {
    border-color: var(--c-dhcp);
    outline: 2px solid var(--c-dhcp);
  }
  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: center;
  }
  .primary {
    background: var(--primary-bg);
    border-color: var(--primary-bg);
    color: var(--primary-fg);
    font-weight: 600;
  }
  @keyframes fade {
    from { opacity: 0; }
  }
  @keyframes rise {
    from { opacity: 0; transform: translateY(12px); }
  }
  @media (prefers-reduced-motion: reduce) {
    .backdrop, .welcome {
      animation: none;
    }
  }
</style>
