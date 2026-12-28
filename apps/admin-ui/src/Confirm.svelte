<script lang="ts">
  import type { Snippet } from "svelte";

  let { label, saving, confirm, cancel, children }: {
    label: string;
    saving: boolean;
    confirm: () => void;
    cancel: () => void;
    children: Snippet;
  } = $props();
</script>

<div class="notice">
  <p>{@render children()}</p>
  <div class="actions">
    <button class="primary" onclick={confirm} disabled={saving}>{label}</button>
    <button onclick={cancel} disabled={saving}>Cancel</button>
  </div>
</div>
