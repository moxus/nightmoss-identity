<script lang="ts">
  import type { Snippet } from "svelte";
  import { errorMessage } from "./api";

  let { title, back, notice = "", error, actions }: {
    title: string;
    back?: { label: string; go: () => void; disabled: boolean };
    notice?: string;
    error?: unknown;
    actions?: Snippet | undefined;
  } = $props();
</script>

{#if back}
  <button class="back" onclick={back.go} disabled={back.disabled}>← {back.label}</button>
{/if}
<div class="page-header">
  <h1 tabindex="-1">{title}</h1>
  {#if actions}<div class="actions">{@render actions()}</div>{/if}
</div>
{#if notice}<p role="status">{notice}</p>{/if}
{#if error}<p class="notice error" role="alert">{errorMessage(error)}</p>{/if}
