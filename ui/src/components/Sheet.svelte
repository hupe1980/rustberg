<script lang="ts">
  // A sheet: one at a time, glass. A native modal dialog, so the browser keeps focus inside it, closes it
  // on Esc and takes the page behind it out of reach.
  import type { Snippet } from "svelte";
  let {
    title,
    onclose,
    wide = false,
    children,
    actions,
  }: { title: string; onclose: () => void; wide?: boolean; children: Snippet; actions?: Snippet } = $props();

  let dialog: HTMLDialogElement | undefined = $state();
  const previous = document.activeElement as HTMLElement | null;

  $effect(() => {
    dialog?.showModal();
    return () => previous?.focus?.();
  });

  function cancel(e: Event) {
    e.preventDefault();
    onclose();
  }
</script>

<!-- The dialog itself is hit only outside its panel. Pressed, not clicked: selecting text and letting go
     outside must not close it. Esc is the keyboard's way to do the same. -->
<!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
<dialog
  class="glass"
  class:wide
  aria-labelledby="sheet-title"
  bind:this={dialog}
  oncancel={cancel}
  onmousedown={(e) => e.target === dialog && onclose()}
>
  <div class="panel">
    <h2 id="sheet-title">{title}</h2>
    <div class="body">{@render children()}</div>
    {#if actions}<footer>{@render actions()}</footer>{/if}
  </div>
</dialog>

<style>
  dialog {
    margin: 8vh auto 0;
    padding: 0;
    width: min(560px, calc(100vw - 32px));
    max-width: none;
    max-height: 84vh;
    overflow: hidden;
    color: var(--text);
    border-radius: var(--r-xl);
    border: 0.5px solid var(--separator);
    box-shadow: var(--shadow-sheet);
    outline: none;
    animation: rise 180ms var(--ease);
  }
  dialog::backdrop {
    background: rgba(0, 0, 0, 0.18);
  }
  .panel {
    display: flex;
    flex-direction: column;
    max-height: 84vh;
  }
  dialog.wide {
    width: min(1040px, calc(100vw - 32px));
  }
  h2 {
    margin: 0;
    padding: 18px 22px 6px;
    font: 600 15px/1.3 var(--display);
  }
  .body {
    padding: 8px 22px 16px;
    overflow: auto;
  }
  footer {
    display: flex;
    justify-content: flex-end;
    align-items: center;
    gap: 8px;
    padding: 12px 22px 18px;
  }
  @keyframes rise {
    from {
      opacity: 0;
      transform: translateY(8px);
    }
  }
</style>
