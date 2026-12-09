<script>
  import { GLOSSARY } from './glossary.js';
  import { settings } from './settings.svelte.js';

  let { term } = $props();

  let open = $state(false);
  let button = $state();
  let position = $state({ left: 0, top: 0 });

  const entry = $derived(GLOSSARY[term]);

  function toggle(event) {
    event.stopPropagation();
    if (!open && button) {
      const rect = button.getBoundingClientRect();
      position = {
        left: Math.max(8, Math.min(rect.left, window.innerWidth - 328)),
        top: rect.bottom + 6
      };
    }
    open = !open;
  }

  function close(event) {
    if (event?.target?.closest?.('.note')) return;
    open = false;
  }
</script>

<svelte:window onclick={close} onkeydown={(e) => e.key === 'Escape' && close()} />

{#if entry}
  <button
    bind:this={button}
    class="help"
    class:open
    aria-label="Что это: {entry.title}"
    aria-expanded={open}
    onclick={toggle}>?</button>
  {#if open}
    <div class="note" role="dialog" style="left:{position.left}px; top:{position.top}px">
      <strong>{entry.title}</strong>
      <p>{settings.level === 'simple' && entry.simple ? entry.simple : entry.text}</p>
    </div>
  {/if}
{/if}
