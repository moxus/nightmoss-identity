<script lang="ts">
  import { onMount } from "svelte";
  import { errorMessage, formatDate, segment, type AdminRequest, type Connection, type Page } from "./api";
  import Confirm from "./Confirm.svelte";
  import AsyncPanel from "./AsyncPanel.svelte";

  let { api, person, ending, end, cancel, close }: {
    api: AdminRequest;
    person: string;
    /** ID of the connection whose end awaits confirmation. */
    ending?: string | undefined;
    end: (id: string) => void;
    cancel: () => void;
    close: (notice?: string) => void;
  } = $props();
  let connections: Connection[] = $state([]);
  let loading = $state(true);
  let error: unknown = $state();
  let saving = $state(false);
  let saveError: unknown = $state();
  const affected = $derived(connections.find(({ id }) => id === ending));
  const path = () => `users/${segment(person)}/connections`;

  async function load() {
    const origin = location.href;
    loading = true;
    error = undefined;
    try { connections = (await api<Page<Connection>>(path())).items; }
    catch (reason) { error = reason; }
    finally { loading = false; }
    if (ending && !error && !affected && location.href === origin) close();
  }

  async function confirmEnd() {
    if (!ending) return;
    const origin = location.href;
    saving = true;
    saveError = undefined;
    try {
      await api(`${path()}/${segment(ending)}`, { method: "DELETE" });
      if (location.href === origin) close("Connection ended.");
    } catch (reason) { saveError = reason; }
    finally { saving = false; }
  }
  onMount(() => { void load(); });
</script>

{#snippet contents(connection: Connection)}
  {#each connection.resources as resource (resource.resource)}
    <small>{resource.name ?? resource.resource}: <code>{resource.scopes.join(" ")}</code></small>
    {#each resource.authorizationDetails as detail (detail.identifier)}
      <small>Only <code>{detail.identifier}</code> ({detail.actions.join(", ")})</small>
    {/each}
  {/each}
{/snippet}

{#if ending}
  <AsyncPanel {loading} {error} retry={load}>
    {#if saveError}<p class="notice error" role="alert">{errorMessage(saveError)}</p>{/if}
    {#if affected}
      <Confirm label="End connection" {saving} confirm={confirmEnd} {cancel}>
        <strong>{affected.clientName}</strong>, connected {formatDate(affected.createdAt)}, gets no new tokens. A token it already has stays valid until it expires. Other connections are not affected.
      </Confirm>
      {@render contents(affected)}
    {/if}
  </AsyncPanel>
{:else}
  <section class="block" aria-label="Connections">
    <h2>Connections</h2>
    <AsyncPanel {loading} {error} retry={load}>
      {#if connections.length === 0}<p class="empty">No connections.</p>{/if}
      <ul class="records">
        {#each connections as connection (connection.id)}
          <li>
            <div class="record-content">
              <strong>{connection.clientName}</strong>
              {@render contents(connection)}
              <small>Connected {formatDate(connection.createdAt)} · last used {formatDate(connection.lastUsedAt)} · ends {formatDate(connection.expiresAt)} if unused</small>
            </div>
            <button onclick={() => end(connection.id)} aria-label={`End connection of ${connection.clientName}, last used ${formatDate(connection.lastUsedAt)}`}>End…</button>
          </li>
        {/each}
      </ul>
    </AsyncPanel>
  </section>
{/if}
<style>
  small { display: block; }
</style>
