<script lang="ts">
  import { onMount } from "svelte";
  import AsyncPanel from "./AsyncPanel.svelte";
  import { errorMessage, formatDate, type AdminRequest, type AuditEvent, type Page } from "./api";

  let { api, compact = false }: { api: AdminRequest; compact?: boolean } = $props();
  let events: AuditEvent[] = $state([]);
  let nextCursor: string | undefined = $state();
  let loading = $state(true);
  let loadingMore = $state(false);
  let error: unknown = $state();
  let paginationError: unknown = $state();

  async function load(append = false) {
    if (append) loadingMore = true;
    else loading = true;
    error = undefined;
    paginationError = undefined;
    try {
      const query = new URLSearchParams({ limit: compact ? "4" : "30", order: "desc" });
      if (append && nextCursor) query.set("after", nextCursor);
      const page = await api<Page<AuditEvent>>(`audit?${query}`);
      events = append ? [...events, ...page.items] : page.items;
      nextCursor = page.nextCursor;
    } catch (failure) {
      if (append) paginationError = failure;
      else error = failure;
    } finally {
      loading = false;
      loadingMore = false;
    }
  }

  function title(type: string) {
    const label = type.replaceAll(/[._-]/g, " ");
    return label.charAt(0).toUpperCase() + label.slice(1);
  }

  onMount(() => { void load(); });
</script>

{#if compact}
  <div class="section-heading">
    <h2>Recent activity</h2>
    <a href="#audit">View audit log</a>
  </div>
{:else}
  <p>Review changes to identities, applications, resources, and credentials.</p>
{/if}
<AsyncPanel {loading} {error} retry={() => load()}>
  {#if events.length === 0}<p class="empty">No activity recorded.</p>{/if}
  <ol class="records audit">
    {#each events as event (event.id)}
      <li>
        <div class="record-content">
          <strong>{title(event.type)}</strong>
          {#if event.subjectId}<small>Subject <code>{event.subjectId}</code></small>{/if}
          {#if !compact && event.actorId}<small>Actor <code>{event.actorId}</code></small>{/if}
          {#if !compact && Object.keys(event.data).length > 0}
            <details><summary>Event details</summary><pre>{JSON.stringify(event.data, null, 2)}</pre></details>
          {/if}
        </div>
        <time datetime={event.occurredAt}>{formatDate(event.occurredAt)}</time>
      </li>
    {/each}
  </ol>
  {#if paginationError}<p class="notice error" role="alert">{errorMessage(paginationError)}</p>{/if}
  {#if !compact && nextCursor}
    <button class="more" onclick={() => load(true)} disabled={loadingMore}>{loadingMore ? "Loading…" : "Load more events"}</button>
  {/if}
</AsyncPanel>
