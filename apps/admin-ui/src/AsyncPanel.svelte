<script lang="ts">
  import type { Snippet } from "svelte";
  import { errorMessage } from "./api";

  let { loading, error, retry, children }: {
    loading: boolean;
    error: unknown;
    retry: () => void;
    children: Snippet;
  } = $props();
</script>

{#if loading}
  <p class="empty" role="status">Loading…</p>
{:else if error}
  <div class="notice error">
    <p role="alert">{errorMessage(error)}</p>
    <button onclick={retry}>Retry</button>
  </div>
{:else}
  {@render children()}
{/if}
