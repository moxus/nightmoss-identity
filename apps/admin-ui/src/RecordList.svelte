<script lang="ts">
  import type { User } from "./api";
  import type { sectionNavigation } from "./navigation";
  import StatusBadge from "./StatusBadge.svelte";

  interface Row {
    id: string;
    name: string;
    detail: string;
    status?: User["status"];
    source?: string;
  }

  let { label, detailLabel, rows, route, code = false, filter = $bindable("") }: {
    label: string;
    detailLabel: string;
    rows: Row[];
    route: ReturnType<typeof sectionNavigation>;
    code?: boolean;
    filter?: string;
  } = $props();
  const matches = $derived(rows.filter((row) => `${row.name} ${row.detail}`.toLowerCase().includes(filter.trim().toLowerCase())));
</script>

{#if rows.length === 0}
  <p class="empty">No {label.toLowerCase()} yet.</p>
{:else}
  <label class="search"><span class="sr-only">Find in {label.toLowerCase()}</span><input type="search" placeholder={"Find by name or " + detailLabel} bind:value={filter} /></label>
  {#if matches.length === 0}<p class="empty">No {label.toLowerCase()} match this search.</p>{/if}
  <ul class="records directory-records" aria-label={label}>
    {#each matches as row (row.id)}
      <li>
        <div class="record-content">
          <strong>{row.name}</strong>
          <small>{#if code}<code>{row.detail}</code>{:else}{row.detail}{/if}</small>
        </div>
        <div class="record-meta">{#if row.status}<StatusBadge status={row.status} />{:else}{row.source}{/if}</div>
        <a class="record-link" href={route.href("id", row.id)} onclick={(event) => route.follow(event, "id", row.id)} aria-label={"View " + row.name}>View</a>
      </li>
    {/each}
  </ul>
{/if}
