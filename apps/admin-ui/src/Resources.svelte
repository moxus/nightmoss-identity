<script lang="ts">
  import { focusHeading, sectionNavigation } from "./navigation";
  import { onMount } from "svelte";
  import ResourceAccess from "./ResourceAccess.svelte";
  import { markEdited } from "./unsaved";
  import PageHeader from "./PageHeader.svelte";
  import RecordList from "./RecordList.svelte";
  import AsyncPanel from "./AsyncPanel.svelte";
  import { segment, sourceLabel, type AdminRequest, type Page, type Resource } from "./api";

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
  let selecting = $state(false);
  let detailsType = $state("");
  let optionsUrl = $state("");
  let removing: string | undefined = $state();
  let newScope = $state("");
  let scopeError = $state("");
  let scopes: { name: string; dynamic: boolean; machine: boolean }[] = $state([]);
  let filter = $state("");
  let scopeInput: HTMLInputElement | undefined = $state();

  // Compare the staged form with the saved resource before sending a PATCH.
  const changes = $derived.by(() => {
    if (!selected) return [];
    const lines: string[] = [];
    if (url.trim() !== selected.resource) lines.push("Change the resource URL to " + url.trim());
    if ((audience.trim() || url.trim()) !== selected.audience)
      lines.push("Change the token audience to " + (audience.trim() || url.trim()));
    const details = selected.authorizationDetails;
    if (!selecting && details) lines.push("Stop asking people to select what a connection may access. Existing connections must sign in again");
    if (selecting && !details) lines.push("Ask people to select what each connection may access. Existing connections must sign in again");
    if (selecting && details && detailsType.trim() !== details.type)
      lines.push("Change the details type to " + detailsType.trim() + ". Existing connections must sign in again");
    if (selecting && details && optionsUrl.trim() !== details.optionsUrl)
      lines.push("Change the options URL to " + optionsUrl.trim());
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
    selecting = selected?.authorizationDetails !== undefined;
    detailsType = selected?.authorizationDetails?.type ?? "";
    optionsUrl = selected?.authorizationDetails?.optionsUrl ?? "";
    newScope = "";
    scopeError = "";
    saveError = undefined;
    notice = "";
    editor = true;
    void focusHeading();
  }

  function back() {
    if ((editor || removing) && selected) route.up("id", selected.name);
    else route.up();
  }

  function closeRemoval(message = "") {
    if (!selected) return;
    removing = undefined;
    route.replace("id", selected.name);
    notice = message;
    void focusHeading();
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
      authorizationDetails: selecting ? { type: detailsType.trim(), optionsUrl: optionsUrl.trim() } : null,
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
      route.replace("id", saved.name);
      selected = saved;
      editor = false;
      notice = previous ? "Resource updated." : "Resource added.";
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
    removing = undefined;
    if (path.length === 1 && path[0] === "new") return edit();
    if (selected && path.length === 3 && path[2] === "edit" && selected.source === "managed") return edit();
    if (selected && path.length === 4 && path[2] === "remove-access" && selected.source !== "builtin") removing = path[3];
    else if (selected && path.length !== 2) route.replace("id", selected.name);
    if (!selected && path.length) route.replace();
    void focusHeading();
  }

  onMount(() => { void load(); });
</script>

<svelte:window onhashchange={restore} />

{#snippet detailActions()}
  <button onclick={() => selected && route.go("id", selected.name, "edit")}>Edit resource</button>
{/snippet}

{#snippet listActions()}
  <button class="primary" onclick={() => route.go("new")} disabled={loading || !!error}>Add resource</button>
{/snippet}

{#if editor || selected}
  <PageHeader
    title={editor ? (selected ? "Edit resource" : "Add resource") : removing ? "Remove access" : selected?.name ?? ""}
    back={{ label: (editor || removing) && selected ? selected.name : "Resources", go: back, disabled: saving }}
    {notice}
    error={saveError}
    actions={!editor && !removing && selected?.source === "managed" ? detailActions : undefined}
  />
  {#if editor}
    <form class="editor" onsubmit={save}>
      <fieldset>
        <legend>Resource details</legend>
        <p>Clients send the resource URL when requesting a token.</p>
        <label>Resource URL <input type="url" required placeholder="https://api.example.com/mcp" bind:value={url} /></label>
        <div class="fields">
          <label>Name <input required pattern={idPattern} readonly={!!selected} bind:value={name} /></label>
          <label>Token audience <input placeholder="Defaults to resource URL" bind:value={audience} /></label>
        </div>
      </fieldset>
      <fieldset>
        <legend>Scope permissions</legend>
        <p>Self-registered clients include ChatGPT and Claude. Each checked scope can be requested for this resource.</p>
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
                    <td><button type="button" onclick={() => { markEdited(); scopes = scopes.filter((item) => item.name !== scope.name); scopeInput?.focus(); }} aria-label={'Remove ' + scope.name}>Remove</button></td>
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
      <fieldset class="scope-options">
        <legend>Selection per connection</legend>
        <p>The consent page lists what the person can share, for example folders or projects, and each connection gets only what is checked. The API has to provide that list.</p>
        <label><input type="checkbox" bind:checked={selecting} /> People select what each connection may access</label>
        {#if selecting}
          <label>Authorization details type <input required maxlength="2048" placeholder="https://api.example.com/authorization/folder" bind:value={detailsType} /></label>
          <label>Options URL <input type="url" required maxlength="2048" placeholder="https://api.example.com/authorization-options/v1" bind:value={optionsUrl} /></label>
        {/if}
      </fieldset>
      {#if selected && changes.length}
        <section aria-label="Pending changes" class="notice">
          <h2>Pending changes</h2>
          <ul>{#each changes as change}<li>{change}</li>{/each}</ul>
        </section>
      {/if}
      <div class="actions">
        <button type="submit" class="primary" disabled={saving || scopes.length === 0 || (!!selected && !changes.length)}>{selected ? "Save changes" : "Add resource"}</button>
        <button type="button" onclick={back} disabled={saving}>Cancel</button>
      </div>
    </form>
  {:else if selected}
    {#if !removing}
      <dl class="details">
        <dt>Resource URL</dt><dd><code>{selected.resource}</code></dd>
        <dt>Token audience</dt><dd><code>{selected.audience}</code></dd>
        <dt>Source</dt><dd>{sourceLabel[selected.source]}</dd>
        {#if selected.authorizationDetails}
          <dt>Selection per connection</dt><dd><code>{selected.authorizationDetails.type}</code></dd>
          <dt>Options URL</dt><dd><code>{selected.authorizationDetails.optionsUrl}</code></dd>
        {/if}
      </dl>
    {/if}
    {#if selected.source !== "builtin"}
      {#key `${selected.name}/${removing}`}
        <ResourceAccess {api} target={{ resource: selected.name }} {removing} remove={(id) => selected && route.go("id", selected.name, "remove-access", id)} cancel={back} close={closeRemoval} clearNotice={() => { notice = ""; }} />
      {/key}
    {/if}
    {#if !removing}
      <section class="block">
        <h2>Scope permissions</h2>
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
      </section>
    {/if}
  {/if}
{:else}
  <PageHeader title="Resources" actions={listActions} />
  <AsyncPanel {loading} {error} retry={load}>
    <RecordList label="Resources" detailLabel="URL" code {route} bind:filter rows={resources.map((item) => ({
      id: item.name, name: item.name, detail: item.resource, source: sourceLabel[item.source],
    }))} />
  </AsyncPanel>
{/if}
