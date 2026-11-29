<script lang="ts">
  import { onMount } from "svelte";

  let { title, value, label, dismiss, children }: {
    title: string;
    value: string;
    label: string;
    dismiss: () => void;
    children?: import("svelte").Snippet;
  } = $props();
  let dialog: HTMLDialogElement;
  let copied = $state(false);
  let copyFailed = $state(false);

  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      copied = true;
      copyFailed = false;
    } catch {
      copyFailed = true;
    }
  }

  onMount(() => { dialog.showModal(); });
</script>

<dialog aria-label={title} bind:this={dialog} oncancel={(event) => event.preventDefault()}>
  <h2>{title}</h2>
  <p>Copy this value before closing. It is shown only once.</p>
  {@render children?.()}
  <label>
    {label}
    <textarea rows="3" readonly {value} onfocus={(event) => event.currentTarget.select()}></textarea>
  </label>
  <div class="actions">
    <button onclick={copy}>{copied ? "Copied" : "Copy value"}</button>
    <button class="primary" onclick={dismiss}>Done</button>
  </div>
  {#if copied}<p class="sr-only" role="status">Copied to clipboard.</p>{/if}
  {#if copyFailed}<p role="status">Select and copy the value manually.</p>{/if}
</dialog>
