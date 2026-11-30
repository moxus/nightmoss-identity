<script lang="ts">
  import { sectionNavigation } from "./navigation";
  import { onMount, tick } from "svelte";
  import ResourceAccess from "./ResourceAccess.svelte";
  import AsyncPanel from "./AsyncPanel.svelte";
  import { errorMessage, segment, sourceLabel, type AdminRequest, type Page, type Resource } from "./api";

  const idPattern = String.raw`[a-z][a-z0-9\-]{0,62}`;

  const route = sectionNavigation("resources");
  let { api }: { api: AdminRequest } = $props();
  let resources: Resource[] = $state([]);
  let selected: Resource | undefined = $state();
  let editor = $state(false);
  let loading = $state(true);
  let error: unknown = $state();
  let saving = $state(false);
  let saveError: unknown = $state();
  let notice = $state("");
  let name = $state("");
  let url = $state("");
  let audience = $state("");
  let newScope = $state("");
  let scopeError = $state("");
  let scopes: { name: string; dynamic: boolean; machine: boolean }[] = $state([]);
  let heading: HTMLHeadingElement | undefined = $state();
  let scopeInput: HTMLInputElement | undefined = $state();

  // Compare the staged form with the saved resource before sending a PATCH.
  const changes = $derived.by(() => {
    if (!selected) return [];
    const lines: string[] = [];
    if (url.trim() !== selected.resource) lines.push("Change the resource URL to " + url.trim());
    if ((audience.trim() || url.trim()) !== selected.audience)
      lines.push("Change the token audience to " + (audience.trim() || url.trim()));
    for (const name of new Set([...selected.scopes, ...scopes.map((row) => row.name)])) {
      const row = scopes.find((item) => item.name === name);
      if (!row) {
        lines.push("Remove scope " + name);
        continue;
      }
      if (!selected.scopes.includes(name)) lines.push("Add scope " + name);
      if (row.dynamic !== selected.dynamicClientScopes.includes(name))
        lines.push((row.dynamic ? "Allow" : "Stop allowing") + " self-registered clients to request " + name);
      if (row.machine !== selected.serviceAccountScopes.includes(name))
        lines.push((row.machine ? "Allow" : "Stop allowing") + " service accounts to request " + name);
    }
    return lines;
  });

  async function focusHeading() {
    await tick();
    heading?.focus();
  }

  async function load() {
    loading = true;
    error = undefined;
    try {
      resources = (await api<Page<Resource>>("resources")).items;
    } catch (reason) {
      error = reason;
    } finally {
      loading = false;
      restore();
    }
  }

  function edit() {
    name = selected?.name ?? "";
    url = selected?.resource ?? "";
    audience = selected?.audience ?? "";
    scopes = selected?.scopes.map((scope) => ({
      name: scope,
      dynamic: selected?.dynamicClientScopes.includes(scope) ?? false,
      machine: selected?.serviceAccountScopes.includes(scope) ?? false,
    })) ?? [];
    newScope = "";
    scopeError = "";
    saveError = undefined;
    notice = "";
    editor = true;
    void focusHeading();
  }

  function back() {
    if (editor && selected) route.up("id", selected.name);
    else route.up();
  }

  function addScope() {
    const scope = newScope.trim();
    if (!/^[\x21\x23-\x5B\x5D-\x7E]{1,128}$/.test(scope) || ["openid", "profile", "email", "offline_access"].includes(scope) || scopes.some((row) => row.name === scope)) {
      scopeError = "Enter a unique, non-reserved OAuth scope without spaces.";
      scopeInput?.focus();
      return;
    }
    scopes = [...scopes, { name: scope, dynamic: false, machine: false }];
    newScope = "";
    scopeError = "";
    scopeInput?.focus();
  }

  async function save(event: SubmitEvent) {
    event.preventDefault();
    if (newScope.trim()) {
      scopeError = "Add the new scope or clear the field before saving.";
      scopeInput?.focus();
      return;
    }
    const origin = location.href;
    saving = true;
    saveError = undefined;
    const body = {
      resource: url.trim(),
      audience: audience.trim() || url.trim(),
      scopes: scopes.map((row) => row.name),
      dynamicClientScopes: scopes.filter((row) => row.dynamic).map((row) => row.name),
      serviceAccountScopes: scopes.filter((row) => row.machine).map((row) => row.name),
    };
    try {
      const previous = selected;
      const saved = previous
        ? await api<Resource>(`resources/${segment(previous.name)}`, { method: "PATCH", body: { ...body, version: previous.version } })
        : await api<Resource>("resources", { method: "POST", body: { ...body, name: name.trim() } });
      if (location.href !== origin) return;
      resources = previous
        ? resources.map((item) => item.name === saved.name ? saved : item)
        : [...resources, saved];
      route.replace();
      selected = undefined;
      editor = false;
      notice = previous ? "Resource policy updated." : "Endpoint registered.";
      void focusHeading();
    } catch (reason) {
      if (location.href === origin) saveError = reason;
    } finally {
      saving = false;
    }
  }

  function restore() {
    const path = route.parts();
    if (!path || loading || error) return;
    selected = path[0] === "id" ? resources.find(item => item.name === path[1]) : undefined;
    notice = "";
    saveError = undefined;
    editor = false;

    if (path.length === 1 && path[0] === "new") return edit();
    if (selected && path.length === 3 && path[2] === "edit" && selected.source === "managed") return edit();
    if (selected && path.length !== 2) route.replace("id", selected.name);
    if (!selected && path.length) route.replace();
    void focusHeading();
  }

  onMount(() => { void load(); });
</script>

<svelte:window onhashchange={restore} />

{#if editor || selected}
  <button class="back" onclick={back} disabled={saving}>← {editor && selected ? selected.name : "Registrations"}</button>
  <h1 tabindex="-1" bind:this={heading}>{editor ? (selected ? "Edit resource policy" : "Add an existing endpoint") : selected?.name}</h1>
  {#if notice}<p role="status">{notice}</p>{/if}
  {#if saveError}<p class="notice error" role="alert">{errorMessage(saveError)}</p>{/if}
  {#if editor}
    <p>Set the token policy for an existing API or MCP endpoint.</p>
    <form class="editor" onsubmit={save}>
      <fieldset>
        <legend>Endpoint details</legend>
        <p>Clients send the resource URL when requesting a token.</p>
        <label>Resource URL <input type="url" required placeholder="https://api.example.com/mcp" bind:value={url} /></label>
        <div class="fields">
          <label>Registration name <input required pattern={idPattern} readonly={!!selected} bind:value={name} /></label>
          <label>Token audience <input placeholder="Defaults to resource URL" bind:value={audience} /></label>
        </div>
      </fieldset>
      <fieldset>
        <legend>Scope permissions</legend>
        <p>Self-registered clients include ChatGPT and Claude. Each checked scope can be requested for this endpoint.</p>
        {#if scopes.length > 0}
          <div class="table-scroll">
            <table>
              <thead><tr><th scope="col">Scope</th><th scope="col">Self-registered clients</th><th scope="col">Service accounts</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
              <tbody>
                {#each scopes as scope (scope.name)}
                  <tr>
                    <th scope="row"><code>{scope.name}</code></th>
                    <td><input type="checkbox" aria-label={'Self-registered clients may request ' + scope.name} bind:checked={scope.dynamic} /></td>
                    <td><input type="checkbox" aria-label={'Service accounts may request ' + scope.name} bind:checked={scope.machine} /></td>
                    <td><button type="button" onclick={() => { scopes = scopes.filter((item) => item.name !== scope.name); scopeInput?.focus(); }} aria-label={'Remove ' + scope.name}>Remove</button></td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {:else}<p class="empty">Add at least one scope.</p>{/if}
        <div class="scope-add">
          <label>New scope <input placeholder="records:read" maxlength="128" bind:this={scopeInput} bind:value={newScope} onkeydown={(event) => { if (event.key === "Enter") { event.preventDefault(); addScope(); } }} /></label>
          <button type="button" onclick={addScope}>Add scope</button>
        </div>
        {#if scopeError}<p role="alert">{scopeError}</p>{/if}
      </fieldset>
      {#if selected && changes.length}
        <section aria-label="Pending changes" class="notice">
          <h3>Pending changes</h3>
          <ul>{#each changes as change}<li>{change}</li>{/each}</ul>
        </section>
      {/if}
      <div class="actions">
        <button type="submit" class="primary" disabled={saving || scopes.length === 0 || (!!selected && !changes.length)}>{selected ? "Save changes" : "Add endpoint"}</button>
        <button type="button" onclick={back} disabled={saving}>Cancel</button>
      </div>
    </form>
  {:else if selected}
    <dl class="details">
      <dt>Resource URL</dt><dd><code>{selected.resource}</code></dd>
      <dt>Audience</dt><dd><code>{selected.audience}</code></dd>
      <dt>Source</dt><dd>{sourceLabel[selected.source]}</dd>
    </dl>
    {#if selected.source !== "builtin"}{#key selected.name}<ResourceAccess {api} target={{ resource: selected.name }} />{/key}{/if}
    <h3>Scope permissions</h3>
    <div class="table-scroll">
      <table>
        <thead><tr><th scope="col">Scope</th><th scope="col">Self-registered clients</th><th scope="col">Service accounts</th></tr></thead>
        <tbody>
          {#each selected.scopes as scope (scope)}
            <tr><th scope="row"><code>{scope}</code></th><td>{selected.dynamicClientScopes.includes(scope) ? "Allowed" : "—"}</td><td>{selected.serviceAccountScopes.includes(scope) ? "Allowed" : "—"}</td></tr>
          {/each}
        </tbody>
      </table>
    </div>
    {#if selected.source === "managed"}<button class="primary more" onclick={() => selected ? route.go("id", selected.name, "edit") : route.go("new")}>Edit policy</button>{/if}
  {/if}
{:else}
  <p>Choose which existing APIs and MCP endpoints Nightmoss Identity can issue tokens for.</p>
  <div class="section-heading">
    <h2 tabindex="-1" bind:this={heading}>Registered endpoints</h2>
    <button class="primary" onclick={() => selected ? route.go("id", selected.name, "edit") : route.go("new")} disabled={loading}>Add endpoint</button>
  </div>
  <AsyncPanel {loading} {error} retry={load}>
    {#if resources.length === 0}<p class="empty">No protected resources registered.</p>{/if}
    {#if notice}<p role="status">{notice}</p>{/if}
    <ul class="records endpoints">
      {#each resources as item (item.name)}
        <li>
          <div class="record-content"><strong>{item.name}</strong><small><code>{item.resource}</code></small></div>
          <span class="badge">{sourceLabel[item.source]}</span>
          <a class="record-link" href={route.href("id", item.name)} onclick={(event) => route.follow(event, "id", item.name)} aria-label={'View registration for ' + item.name}>View registration</a>
        </li>
      {/each}
    </ul>
  </AsyncPanel>
{/if}
