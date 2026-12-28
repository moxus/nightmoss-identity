<script lang="ts">
  import { focusHeading, sectionNavigation } from "./navigation";
  import { onMount } from "svelte";
  import { allPages, segment, type AdminRequest, type Client, type IssuedClient, type Page, type Resource, type User } from "./api";
  import PageHeader from "./PageHeader.svelte";
  import RecordList from "./RecordList.svelte";
  import StatusBadge from "./StatusBadge.svelte";
  import Confirm from "./Confirm.svelte";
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
  let transition: "disable" | "reenable" | undefined = $state();
  let name = $state("");
  let saving = $state(false);
  let saveError: unknown = $state();
  let notice = $state("");
  let issue: IssuedClient | undefined = $state();
  let filter = $state("");
  const verbs = { disable: "Disable account", reenable: "Enable account" };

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
    if ((editor || action || transition) && selected) route.up("id", selected.id);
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
        notice = "Service account added.";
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
        notice = "Client added.";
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

  async function applyTransition() {
    if (!selected || !transition) return;
    const origin = location.href;
    const operation = transition;
    saving = true;
    saveError = undefined;
    try {
      const account = await api<User>(`users/${segment(selected.id)}/${operation}`, { method: "POST" });
      if (location.href !== origin) return;
      accounts = accounts.map((item) => item.id === account.id ? account : item);
      selected = account;
      transition = undefined;
      route.replace("id", account.id);
      notice = operation === "disable" ? "Account disabled." : "Account enabled.";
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
    selected = path[0] === "id" ? accounts.find(item => item.id === path[1]) : undefined;
    notice = "";
    saveError = undefined;
    editor = undefined;
    action = undefined;
    transition = undefined;
    issue = undefined;
    if (path.length === 1 && path[0] === "new") return edit("account");
    if (selected) {
      const account = selected;
      if (path.length === 3 && path[2] === "disable" && account.status !== "disabled") transition = "disable";
      if (path.length === 3 && path[2] === "reenable" && account.status === "disabled") transition = "reenable";
      clients = [];
      void loadClients(account).then(() => {
        if (location.hash !== route.href(...path) || clientError) return;
        const client = clients.find(item => item.clientId === path[3]);
        if (path.length === 4 && client && (path[2] === "revoke" || (path[2] === "rotate" && account.status === "active"))) confirm(path[2], client);
        else if (path.length !== 2 && !editor && !transition) route.replace("id", account.id);
      });
      if (path.length === 3 && path[2] === "new-client" && account.status === "active") return edit("client");
    } else if (path.length) route.replace();
    void focusHeading();
  }

  onMount(() => { void load(); });
</script>

<svelte:window onhashchange={restore} />

{#snippet listActions()}
  <button class="primary" onclick={() => route.go("new")} disabled={loading || !!error}>Add service account</button>
{/snippet}

{#snippet detailActions()}
  {#if selected}
    {@const change = selected.status === "disabled" ? "reenable" : "disable"}
    <button onclick={() => selected && route.go("id", selected.id, change)}>{verbs[change]}…</button>
  {/if}
{/snippet}

{#if editor || selected}
  {@const nested = editor || action || transition}
  <PageHeader
    title={editor === "account" ? "Add service account" : editor === "client" ? "Add client" : action ? (action.type === "rotate" ? "Rotate secret" : "Revoke client") : transition ? verbs[transition] : selected?.displayName ?? ""}
    back={{ label: nested && selected ? selected.displayName : "Service accounts", go: back, disabled: saving }}
    {notice}
    error={saveError}
    actions={nested ? undefined : detailActions}
  />
  {#if editor === "account"}
    <form class="editor narrow" onsubmit={save}>
      <label>Display name <input bind:value={name} required maxlength="100" /></label>
      <div class="actions">
        <button class="primary" type="submit" disabled={saving}>Add service account</button>
        <button type="button" onclick={back} disabled={saving}>Cancel</button>
      </div>
    </form>
  {:else if editor === "client"}
    <AsyncPanel loading={loadingResources} error={resourceError} retry={loadResources}>
      {#if resources.length === 0}
        <p class="empty">Allow service-account scopes on a <a href="#resources">resource</a> before adding a client.</p>
      {:else}
        <form class="editor narrow" onsubmit={save}>
          <label>Name <input bind:value={name} required maxlength="200" /></label>
          <label>Resource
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
            <button class="primary" type="submit" disabled={saving || scopes.length === 0 || scopes.length > 32}>Add client</button>
            <button type="button" onclick={back} disabled={saving}>Cancel</button>
          </div>
          {#if scopes.length > 32}<p role="alert">Select up to 32 scopes.</p>{/if}
        </form>
      {/if}
    </AsyncPanel>
  {:else if action}
    <Confirm label={action.type === "rotate" ? "Rotate secret" : "Revoke client"} {saving} confirm={changeClient} cancel={back}>
      {#if action.type === "rotate"}The current secret of <strong>{action.client.clientName}</strong> will stop working.
      {:else}<strong>{action.client.clientName}</strong> will no longer be able to obtain new tokens.{/if}
    </Confirm>
  {:else if selected && transition}
    <Confirm label={verbs[transition]} {saving} confirm={applyTransition} cancel={back}>
      {#if transition === "disable"}The clients of <strong>{selected.displayName}</strong> will not get new tokens until the account is enabled again.
      {:else}The clients of <strong>{selected.displayName}</strong> will be able to get tokens again.{/if}
    </Confirm>
  {:else if selected}
    <dl class="details">
      <dt>Account ID</dt><dd><code>{selected.id}</code></dd>
      <dt>Status</dt><dd><StatusBadge status={selected.status} /></dd>
    </dl>
    <div class="section-heading">
      <h2>OAuth clients</h2>
      <button class="primary" onclick={() => selected && route.go("id", selected.id, "new-client")} disabled={loadingClients || !!clientError || selected.status !== "active"}>Add client</button>
    </div>
    <AsyncPanel loading={loadingClients} error={clientError} retry={() => selected && loadClients(selected)}>
      {#if clients.length === 0}<p class="empty">No clients yet.</p>{/if}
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
              <button disabled={selected?.status !== "active"} onclick={() => selected && route.go("id", selected.id, "rotate", client.clientId)}>Rotate secret…</button>
              <button onclick={() => selected && route.go("id", selected.id, "revoke", client.clientId)}>Revoke…</button>
            </div>
          </li>
        {/each}
      </ul>
    </AsyncPanel>
  {/if}
{:else}
  <PageHeader title="Service accounts" actions={listActions} />
  <AsyncPanel {loading} {error} retry={load}>
    <RecordList label="Service accounts" detailLabel="ID" code {route} bind:filter rows={accounts.map((account) => ({
      id: account.id, name: account.displayName, detail: account.id, status: account.status,
    }))} />
  </AsyncPanel>
{/if}

{#if issue}
  <Secret title="Client secret" value={issue.clientSecret} label="Client secret" dismiss={() => { issue = undefined; void focusHeading(); }}>
    <p>Store it securely with client ID <code>{issue.clientId}</code>.</p>
  </Secret>
{/if}
