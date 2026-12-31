<script lang="ts">
  import { onMount } from "svelte";
  import { allPages, errorMessage, segment, type AdminRequest, type User } from "./api";
  import Confirm from "./Confirm.svelte";
  import AsyncPanel from "./AsyncPanel.svelte";

  type Mode = "assigned" | "all-people";
  /** "administrator" marks the built-in management API, which the role opens without an assignment. */
  type Assignment = { name: string; mode: Mode | "administrator"; assigned: boolean };
  let { api, target, removing, remove, cancel, close, clearNotice }: {
    api: AdminRequest;
    target: { person: string } | { resource: string };
    /** Resource name or person ID whose access removal awaits confirmation. */
    removing?: string | undefined;
    remove: (key: string) => void;
    cancel: () => void;
    close: (notice?: string) => void;
    /** Drops the page-level notice before a change reports its own. */
    clearNotice: () => void;
  } = $props();
  let resources: Assignment[] = $state([]);
  let people: User[] = $state([]);
  let members: string[] = $state([]);
  let mode: Mode = $state("assigned");
  let draftMode: Mode = $state("assigned");
  let person = $state("");
  let loading = $state(true);
  let saving = $state(false);
  let error: unknown = $state();
  let saveError: unknown = $state();
  let notice = $state("");
  const available = $derived(people.filter(user => !members.includes(user.id)));
  const openToAll = $derived.by(() => "resource" in target && mode === "all-people");
  const accessPath = (name: string) => "resources/" + segment(name) + "/access";

  async function load() {
    const origin = location.href;
    loading = true;
    error = undefined;
    try {
      if ("person" in target) {
        resources = (await api<{ items: Assignment[] }>("users/" + segment(target.person) + "/resource-access")).items;
      } else {
        const [access, users] = await Promise.all([
          api<{ mode: Mode; userIds: string[] }>(accessPath(target.resource)), allPages<User>(api, "users"),
        ]);
        people = users.filter(user => user.kind === "human");
        members = access.userIds;
        mode = draftMode = access.mode;
      }
    } catch (reason) { error = reason; }
    finally { loading = false; }
    if (!removing || error) return;
    const assigned = "person" in target
      ? resources.some(item => item.name === removing && item.mode === "assigned" && item.assigned)
      : people.some(user => user.id === removing) && members.includes(removing);
    if (!assigned && location.href === origin) close();
  }

  async function saveMode() {
    if (!("resource" in target)) return;
    saving = true; saveError = undefined; notice = ""; clearNotice();
    try {
      await api(accessPath(target.resource), { method: "PUT", body: { mode: draftMode } });
      mode = draftMode;
      notice = "Access updated.";
    } catch (reason) { saveError = reason; }
    finally { saving = false; }
  }

  async function grant(name: string, id: string) {
    saving = true; saveError = undefined; notice = ""; clearNotice();
    try {
      await api(accessPath(name) + "/" + segment(id), { method: "PUT" });
      resources = resources.map(item => item.name === name ? { ...item, assigned: true } : item);
      members = [...members, id];
      person = "";
      notice = openToAll ? "Assignment added." : "Access granted.";
    } catch (reason) { saveError = reason; }
    finally { saving = false; }
  }

  async function confirmRemoval() {
    if (!removing) return;
    const origin = location.href;
    const [name, id] = "person" in target ? [removing, target.person] : [target.resource, removing];
    saving = true; saveError = undefined;
    try {
      await api(accessPath(name) + "/" + segment(id), { method: "DELETE" });
      if (location.href === origin) close(openToAll ? "Assignment removed. All active people still have access." : "Access removed.");
    } catch (reason) { saveError = reason; }
    finally { saving = false; }
  }
  onMount(() => { void load(); });
</script>

{#if removing}
  <AsyncPanel {loading} {error} retry={load}>
    {#if saveError}<p class="notice error" role="alert">{errorMessage(saveError)}</p>{/if}
    <Confirm label={openToAll ? "Remove assignment" : "Remove access"} {saving} confirm={confirmRemoval} {cancel}>
      {#if "person" in target}This person will lose their assignment to <strong>{removing}</strong>.
      {:else}<strong>{people.find(user => user.id === removing)?.displayName}</strong> will lose their assignment to this resource.{#if openToAll} All active people keep access until it is restricted.{/if}{/if}
    </Confirm>
  </AsyncPanel>
{:else}
<section class="block" aria-label={"person" in target ? "Resource access" : "People with access"}>
  <h2>{"person" in target ? "Resource access" : "People with access"}</h2>
  <AsyncPanel {loading} {error} retry={load}>
    {#if notice}<p role="status">{notice}</p>{/if}
    {#if saveError}<p class="notice error" role="alert">{errorMessage(saveError)}</p>{/if}
    {#if "person" in target}
      {@const id = target.person}
      {#if resources.length === 0}<p class="empty">No resources yet.</p>{/if}
      <ul class="records">
        {#each resources as entry (entry.name)}
          <li>
            <div class="record-content">
              <a href={"#resources/id/" + segment(entry.name)}>{entry.name}</a>
              <small>{entry.mode === "administrator" ? "Access through administrator role" : entry.mode === "all-people" ? "All people have access" : entry.assigned ? "Assigned" : "No access"}</small>
            </div>
            {#if entry.mode === "assigned"}
              {#if entry.assigned}
                <button disabled={saving} onclick={() => remove(entry.name)}>Remove access…</button>
              {:else}
                <button disabled={saving} onclick={() => grant(entry.name, id)}>Grant access</button>
              {/if}
            {/if}
          </li>
        {/each}
      </ul>
    {:else}
      {@const name = target.resource}
      <form onsubmit={(event) => { event.preventDefault(); void saveMode(); }}>
        <label>Who can access this resource
          <select bind:value={draftMode} disabled={saving}>
            <option value="assigned">Assigned people only</option>
            <option value="all-people">All people</option>
          </select>
        </label>
        <button disabled={saving || draftMode === mode}>Save access</button>
      </form>
      {#if draftMode !== mode}
        <p role="status">{draftMode === "all-people" ? "Saving gives every active person access." : "Saving restricts access to the people listed below."}</p>
      {/if}
      <h3>Assigned people</h3>
      {#if mode === "all-people"}<p>All active people have access. This list applies when access is restricted.</p>{/if}
      <ul class="records">
        {#each people.filter(user => members.includes(user.id)) as user (user.id)}
          <li>
            <div class="record-content"><a href={"#people/id/" + segment(user.id)}>{user.displayName}</a><small>{user.login}</small></div>
            <button disabled={saving} onclick={() => remove(user.id)}>{openToAll ? "Remove assignment…" : "Remove access…"}</button>
          </li>
        {/each}
      </ul>
      {#if !members.length}<p class="empty">No people assigned yet.</p>{/if}
      {#if available.length}
        <form onsubmit={(event) => { event.preventDefault(); if (person) void grant(name, person); }}>
          <div class="picker"><label for="resource-member">Person</label><select id="resource-member" bind:value={person} disabled={saving}><option value="">Select a person</option>
            {#each available as user (user.id)}<option value={user.id}>{user.displayName} ({user.login})</option>{/each}
          </select></div>
          <button disabled={saving || !person}>{openToAll ? "Add assignment" : "Grant access"}</button>
        </form>
      {/if}
    {/if}
  </AsyncPanel>
</section>
{/if}
<style>
  h3 { margin-block: 20px 12px; }
  form { display: flex; align-items: end; flex-wrap: wrap; gap: 8px; margin-block: 12px; }
  .picker { display: grid; gap: 6px; }
  label, .picker { flex: 1 1 225px; max-width: 450px; min-width: 0; }
</style>
