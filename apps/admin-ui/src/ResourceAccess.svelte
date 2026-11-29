<script lang="ts">
  import { onMount } from "svelte";
  import { allPages, errorMessage, segment, type AdminRequest, type User } from "./api";
  import AsyncPanel from "./AsyncPanel.svelte";

  type Mode = "assigned" | "all-people";
  type Assignment = { name: string; mode: Mode; assigned: boolean };
  let { api, target }: { api: AdminRequest; target: { person: string } | { resource: string } } = $props();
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
  const accessPath = (name: string) => "resources/" + segment(name) + "/access";

  async function load() {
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
  }

  async function saveMode() {
    if (!("resource" in target)) return;
    saving = true; saveError = undefined; notice = "";
    try {
      await api(accessPath(target.resource), { method: "PUT", body: { mode: draftMode } });
      mode = draftMode;
      notice = "Access policy saved.";
    } catch (reason) { saveError = reason; }
    finally { saving = false; }
  }

  async function assign(name: string, id: string, grant: boolean) {
    saving = true; saveError = undefined; notice = "";
    try {
      await api(accessPath(name) + "/" + segment(id), { method: grant ? "PUT" : "DELETE" });
      resources = resources.map(item => item.name === name ? { ...item, assigned: grant } : item);
      members = grant ? [...members, id] : members.filter(member => member !== id);
      person = "";
      notice = grant ? "Assignment added." : "Assignment removed.";
    } catch (reason) { saveError = reason; }
    finally { saving = false; }
  }
  onMount(() => { void load(); });
</script>

<section class="access" aria-label={"person" in target ? "Resource access" : "People with access"}>
  <h2>{"person" in target ? "Resource access" : "People with access"}</h2>
  <AsyncPanel {loading} {error} retry={load}>
    {#if "person" in target}
      {@const id = target.person}
      {#if resources.length === 0}<p>No resources registered.</p>{/if}
      <ul class="records">
        {#each resources as entry (entry.name)}
          <li>
            <div class="record-content">
              <a href={"#resources/id/" + segment(entry.name)}>{entry.name}</a>
              <small>{entry.mode === "all-people" ? "All people have access" : entry.assigned ? "Assigned" : "No access"}</small>
            </div>
            {#if entry.mode === "assigned"}
              <button disabled={saving} onclick={() => assign(entry.name, id, !entry.assigned)}>{entry.assigned ? "Remove access" : "Grant access"}</button>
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
        <button disabled={saving || draftMode === mode}>Save policy</button>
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
            <button disabled={saving} onclick={() => assign(name, user.id, false)}>Remove assignment</button>
          </li>
        {/each}
      </ul>
      {#if !members.length}<p>No people assigned.</p>{/if}
      {#if available.length}
        <form onsubmit={(event) => { event.preventDefault(); if (person) void assign(name, person, true); }}>
          <div class="picker"><label for="resource-member">Person</label><select id="resource-member" bind:value={person} disabled={saving}><option value="">Select a person</option>
            {#each available as user (user.id)}<option value={user.id}>{user.displayName} ({user.login})</option>{/each}
          </select></div>
          <button disabled={saving || !person}>Add assignment</button>
        </form>
      {/if}
    {/if}
    {#if notice}<p role="status">{notice}</p>{/if}
    {#if saveError}<p class="notice error" role="alert">{errorMessage(saveError)}</p>{/if}
  </AsyncPanel>
</section>
<style>
  .access { margin-block: 2rem; }
  h2, h3 { margin-bottom: .6rem; }
  h3 { margin-top: 1.4rem; }
  form { display: flex; align-items: end; flex-wrap: wrap; gap: .65rem; margin-block: .75rem; }
  .picker { display: grid; gap: .35rem; }
  label, .picker { flex: 1 1 15rem; max-width: 30rem; min-width: 0; }
</style>
