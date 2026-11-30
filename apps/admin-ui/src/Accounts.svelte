<script lang="ts">
  import { sectionNavigation } from "./navigation";
  import { onMount, tick } from "svelte";
  import { allPages, errorMessage, segment, statusLabel, type AdminRequest, type Client, type IssuedClient, type Page, type Resource, type User } from "./api";
  import AsyncPanel from "./AsyncPanel.svelte";
  import Secret from "./Secret.svelte";

  const route = sectionNavigation("service-accounts");
  let { api }: { api: AdminRequest } = $props();
  let accounts: User[] = $state([]);
  let selected: User | undefined = $state();
  let clients: Client[] = $state([]);
  let resources: Resource[] = $state([]);
  let resourceName = $state("");
  let scopes: string[] = $state([]);
  const resource = $derived(resources.find(({ name }) => name === resourceName));
  let loading = $state(true);
  let error: unknown = $state();
  let loadingClients = $state(false);
  let clientError: unknown = $state();
  let loadingResources = $state(false);
  let resourceError: unknown = $state();
  let editor: "account" | "client" | undefined = $state();
  let action: { type: "rotate" | "revoke"; client: Client } | undefined = $state();
  let name = $state("");
  let saving = $state(false);
  let saveError: unknown = $state();
  let notice = $state("");
  let issue: IssuedClient | undefined = $state();
  let heading: HTMLHeadingElement | undefined = $state();

  async function focusHeading() {
    await tick();
    heading?.focus();
  }

  async function load() {
    loading = true;
    error = undefined;
    try {
      accounts = (await allPages<User>(api, "users")).filter((user) => user.kind === "service");
    } catch (reason) {
      error = reason;
    } finally {
      loading = false;
      restore();
    }
  }

  async function loadClients(account: User) {
    loadingClients = true;
    clientError = undefined;
    try {
      const loaded = await allPages<Client>(api, `service-accounts/${segment(account.id)}/clients`);
      if (selected?.id === account.id) clients = loaded;
    } catch (reason) {
      if (selected?.id === account.id) clientError = reason;
    } finally {
      if (selected?.id === account.id) loadingClients = false;
    }
  }

  async function loadResources() {
    loadingResources = true;
    resourceError = undefined;
    try {
      resources = (await api<Page<Resource>>("resources")).items.filter((item) => item.serviceAccountScopes.length > 0);
    } catch (reason) {
      resourceError = reason;
    } finally {
      loadingResources = false;
    }
  }

  function open(account: User) {
    selected = account;
    clients = [];
    notice = "";
    void loadClients(account);
    void focusHeading();
  }

  function edit(type: "account" | "client") {
    editor = type;
    name = "";
    notice = "";
    saveError = undefined;
    action = undefined;
    if (type === "client") {
      scopes = [];
      resourceName = "";
      void loadResources();
    }
    void focusHeading();
  }

  function back() {
    if ((editor || action) && selected) route.up("id", selected.id);
    else route.up();
  }

  async function save(event: SubmitEvent) {
    event.preventDefault();
    const origin = location.href;
    saving = true;
    saveError = undefined;
    try {
      if (editor === "account") {
        const account = await api<User>("service-accounts", { method: "POST", body: { displayName: name.trim() } });
        if (location.href !== origin) return;
        accounts = [...accounts, account];
        editor = undefined;
        route.replace("id", account.id);
        open(account);
        notice = "Service account created.";
      } else if (selected && resource && scopes.length > 0) {
        const clientName = name.trim();
        const issued = await api<IssuedClient>(`service-accounts/${segment(selected.id)}/clients`, {
          method: "POST", body: { clientName, resource: resource.name, scopes: $state.snapshot(scopes) },
        });
        if (location.href !== origin) return;
        issue = issued;
        clients = [...clients, { clientName, clientId: issue.clientId, resource: issue.resource, scopes: issue.scopes }];
        editor = undefined;
        route.replace("id", selected.id);
        notice = "Client created.";
      }
    } catch (reason) {
      if (location.href === origin) saveError = reason;
    } finally {
      saving = false;
    }
  }

  function confirm(type: "rotate" | "revoke", client: Client) {
    action = { type, client };
    saveError = undefined;
    notice = "";
    void focusHeading();
  }

  async function changeClient() {
    if (!action) return;
    const origin = location.href;
    saving = true;
    saveError = undefined;
    const id = action.client.clientId;
    try {
      if (action.type === "rotate") {
        const issued = await api<IssuedClient>(`clients/${segment(id)}/rotate-secret`, { method: "POST" });
        if (location.href !== origin) return;
        issue = issued;
        notice = "Client secret rotated.";
      } else {
        await api<void>(`clients/${segment(id)}/revoke`, { method: "DELETE" });
        if (location.href !== origin) return;
        clients = clients.filter(({ clientId }) => clientId !== id);
        notice = "Client revoked.";
      }
      if (selected) route.replace("id", selected.id);
      action = undefined;
      if (!issue) void focusHeading();
    } catch (reason) {
      if (location.href === origin) saveError = reason;
    } finally {
      saving = false;
    }
  }

  function restore() {
    const path = route.parts();
    if (!path || loading || error) return;
    selected = path[0] === "id" ? accounts.find(item => item.id === path[1]) : undefined;
    notice = "";
    saveError = undefined;
    editor = undefined;
    action = undefined;
    issue = undefined;
    if (path.length === 1 && path[0] === "new") return edit("account");
    if (selected) {
      const account = selected;
      clients = [];
      void loadClients(account).then(() => {
        if (location.hash !== route.href(...path) || clientError) return;
        const client = clients.find(item => item.clientId === path[3]);
        if (path.length === 4 && client && (path[2] === "rotate" || path[2] === "revoke")) confirm(path[2], client);
        else if (path.length !== 2 && !editor) route.replace("id", account.id);
      });
      if (path.length === 3 && path[2] === "new-client" && account.status === "active") return edit("client");
    } else if (path.length) route.replace();
    void focusHeading();
  }

  onMount(() => { void load(); });
</script>

<svelte:window onhashchange={restore} />

{#if editor || selected}
  <button class="back" onclick={back} disabled={saving}>← {(editor || action) && selected ? selected.displayName : "Service accounts"}</button>
  <h1 tabindex="-1" bind:this={heading}>{editor === "account" ? "Add service account" : editor === "client" ? "Add client" : action ? (action.type === "rotate" ? "Rotate client secret" : "Revoke client") : selected?.displayName}</h1>
  {#if notice}<p role="status">{notice}</p>{/if}
  {#if saveError}<p class="notice error" role="alert">{errorMessage(saveError)}</p>{/if}
  {#if editor === "account"}
    <form class="editor narrow" onsubmit={save}>
      <label>Display name <input bind:value={name} required maxlength="100" /></label>
      <div class="actions">
        <button class="primary" type="submit" disabled={saving}>Create service account</button>
        <button type="button" onclick={back} disabled={saving}>Cancel</button>
      </div>
    </form>
  {:else if editor === "client"}
    <AsyncPanel loading={loadingResources} error={resourceError} retry={loadResources}>
      {#if resources.length === 0}
        <p class="empty">Allow service-account scopes on a <a href="#resources">protected resource</a> before creating a client.</p>
      {:else}
        <form class="editor narrow" onsubmit={save}>
          <label>Client name <input bind:value={name} required maxlength="200" /></label>
          <label>Protected resource
            <select required bind:value={resourceName} onchange={() => { scopes = []; }}>
              <option value="" disabled>Select a resource</option>
              {#each resources as item (item.name)}<option value={item.name}>{item.name}</option>{/each}
            </select>
          </label>
          {#if resource}
            <fieldset class="scope-options">
              <legend>Allowed scopes</legend>
              {#each resource.serviceAccountScopes as scope (scope)}
                <label><input type="checkbox" bind:group={scopes} value={scope} /> <code>{scope}</code></label>
              {/each}
            </fieldset>
          {/if}
          <div class="actions">
            <button class="primary" type="submit" disabled={saving || scopes.length === 0 || scopes.length > 32}>Create client</button>
            <button type="button" onclick={back} disabled={saving}>Cancel</button>
          </div>
          {#if scopes.length > 32}<p role="alert">Select up to 32 scopes.</p>{/if}
        </form>
      {/if}
    </AsyncPanel>
  {:else if action}
    <div class="notice">
      <p>{action.type === "rotate" ? "The current secret will stop working for" : "This client will no longer be able to obtain new tokens"} <strong>{action.client.clientName}</strong>.</p>
      <div class="actions">
        <button class="primary" onclick={changeClient} disabled={saving}>{action.type === "rotate" ? "Rotate secret" : "Revoke client"}</button>
        <button onclick={back} disabled={saving}>Cancel</button>
      </div>
    </div>
  {:else if selected}
    <dl class="details">
      <dt>Account ID</dt><dd><code>{selected.id}</code></dd>
      <dt>Status</dt><dd>{statusLabel[selected.status]}</dd>
    </dl>
    <div class="section-heading">
      <h3>OAuth clients</h3>
      <button class="primary" onclick={() => selected && route.go("id", selected.id, "new-client")} disabled={loadingClients || !!clientError || selected.status !== "active"}>Add client</button>
    </div>
    <AsyncPanel loading={loadingClients} error={clientError} retry={() => selected && loadClients(selected)}>
      {#if clients.length === 0}<p class="empty">No clients for this service account yet.</p>{/if}
      <ul class="records">
        {#each clients as client (client.clientId)}
          <li>
            <div class="record-content">
              <strong>{client.clientName}</strong>
              <small><code>{client.clientId}</code></small>
              <small>Resource <code>{client.resource}</code></small>
              <small>Scopes <code>{client.scopes.join(", ")}</code></small>
            </div>
            <div class="actions">
              <button onclick={() => selected && route.go("id", selected.id, "rotate", client.clientId)}>Rotate secret…</button>
              <button onclick={() => selected && route.go("id", selected.id, "revoke", client.clientId)}>Revoke…</button>
            </div>
          </li>
        {/each}
      </ul>
    </AsyncPanel>
  {/if}
{:else}
  <p>Manage machine identities for unattended jobs and integrations.</p>
  <div class="section-heading">
    <h2 tabindex="-1" bind:this={heading}>Accounts</h2>
    <button class="primary" onclick={() => route.go("new")} disabled={loading}>Add service account</button>
  </div>
  <AsyncPanel {loading} {error} retry={load}>
    {#if accounts.length === 0}<p class="empty">No service accounts yet.</p>{/if}
    <ul class="records">
      {#each accounts as account (account.id)}
        <li>
          <div class="record-content"><strong>{account.displayName}</strong><small><code>{account.id}</code></small></div>
          <span class="badge" class:disabled={account.status === "disabled"}>{statusLabel[account.status]}</span>
          <a class="record-link" href={route.href("id", account.id)} onclick={(event) => route.follow(event, "id", account.id)} aria-label={'View ' + account.displayName}>View</a>
        </li>
      {/each}
    </ul>
  </AsyncPanel>
{/if}

{#if issue}
  <Secret title="Client secret" value={issue.clientSecret} label="Client secret" dismiss={() => { issue = undefined; void focusHeading(); }}>
    <p>Store it securely with client ID <code>{issue.clientId}</code>.</p>
  </Secret>
{/if}
