<script lang="ts">
  import { focusHeading, sectionNavigation } from "./navigation";
  import { onMount } from "svelte";
  import { allPages, errorMessage, formatDate, segment, type AdminRequest, type IssuedCredential, type User } from "./api";
  import ResourceAccess from "./ResourceAccess.svelte";
  import PageHeader from "./PageHeader.svelte";
  import RecordList from "./RecordList.svelte";
  import StatusBadge from "./StatusBadge.svelte";
  import Confirm from "./Confirm.svelte";
  import AsyncPanel from "./AsyncPanel.svelte";
  import Secret from "./Secret.svelte";

  const route = sectionNavigation("people");
  let { api, currentUserId }: { api: AdminRequest; currentUserId: string } = $props();
  let users: User[] = $state([]);
  let loading = $state(true);
  let error: unknown = $state();
  let selected: User | undefined = $state();
  let editor: "add" | "edit" | undefined = $state();
  let transition: "disable" | "reenable" | "setup" | "recovery" | "promote" | "demote" | undefined = $state();
  /** Undefined until the role of the selected person is known. */
  let administrator: boolean | undefined = $state();
  let roleError: unknown = $state();
  let removing: string | undefined = $state();
  let displayName = $state("");
  let login = $state("");
  let filter = $state("");
  let issue: IssuedCredential | undefined = $state();
  let saving = $state(false);
  let saveError: unknown = $state();
  let notice = $state("");
  const verbs = { disable: "Disable account", reenable: "Enable account", setup: "Issue new setup credential", recovery: "Issue recovery credential", promote: "Make administrator", demote: "Remove administrator" };
  const outcomes = { disable: "Account disabled.", reenable: "Account enabled.", setup: "Setup credential issued.", recovery: "Recovery credential issued.", promote: "Administrator role granted.", demote: "Administrator role removed." };

  async function load() {
    loading = true;
    error = undefined;
    try {
      users = (await allPages<User>(api, "users")).filter((user) => user.kind === "human");
    } catch (reason) {
      error = reason;
    } finally {
      loading = false;
      restore();
    }
  }

  async function loadRole(user: User) {
    administrator = undefined;
    roleError = undefined;
    if (user.status !== "active") return;
    try {
      const role = await api<{ administrator: boolean }>(`users/${segment(user.id)}/administrator`);
      if (selected?.id === user.id) administrator = role.administrator;
    } catch (reason) {
      if (selected?.id === user.id) roleError = reason;
    }
  }

  function edit(user?: User) {
    notice = "";
    saveError = undefined;
    transition = undefined;
    editor = user ? "edit" : "add";
    displayName = user?.displayName ?? "";
    login = user?.login ?? "";
    void focusHeading();
  }

  function back() {
    if ((editor || transition || removing) && selected) route.up("id", selected.id);
    else route.up();
  }

  function closeRemoval(message = "") {
    if (!selected) return;
    removing = undefined;
    route.replace("id", selected.id);
    notice = message;
    void focusHeading();
  }

  function upsert(user: User) {
    users = users.some(({ id }) => id === user.id)
      ? users.map((item) => item.id === user.id ? user : item)
      : [...users, user];
    selected = user;
  }

  async function save(event: SubmitEvent) {
    event.preventDefault();
    const origin = location.href;
    saving = true;
    saveError = undefined;
    const body = { login: login.trim(), displayName: displayName.trim() };
    try {
      if (editor === "edit" && selected) {
        const saved = await api<User>(`users/${segment(selected.id)}`, { method: "PATCH", version: selected.version, body });
        if (location.href !== origin) return;
        upsert(saved);
        notice = "Person updated.";
      } else {
        const issued = await api<IssuedCredential>("users", { method: "POST", body });
        if (location.href !== origin) return;
        upsert(issued.user);
        issue = issued;
        notice = "Person added.";
      }
      editor = undefined;
      if (selected) route.replace("id", selected.id);
      if (!issue) await focusHeading();
    } catch (reason) {
      if (location.href === origin) saveError = reason;
    } finally {
      saving = false;
    }
  }

  async function applyTransition() {
    if (!selected || !transition) return;
    const origin = location.href;
    saving = true;
    saveError = undefined;
    const operation = transition;
    const path = `users/${segment(selected.id)}/${operation}`;
    try {
      if (operation === "setup" || operation === "recovery") {
        const issued = await api<IssuedCredential>(path, { method: "POST" });
        if (location.href !== origin) return;
        upsert(issued.user);
        issue = issued;
      } else if (operation === "promote" || operation === "demote") {
        await api<void>(`users/${segment(selected.id)}/administrator`, { method: operation === "promote" ? "PUT" : "DELETE" });
        if (location.href !== origin) return;
        administrator = operation === "promote";
      } else {
        const saved = await api<User>(path, { method: "POST" });
        if (location.href !== origin) return;
        upsert(saved);
        void loadRole(saved);
      }
      transition = undefined;
      route.replace("id", selected.id);
      notice = outcomes[operation];
      if (!issue) await focusHeading();
    } catch (reason) {
      if (location.href === origin) saveError = reason;
    } finally {
      saving = false;
    }
  }

  function restore() {
    const path = route.parts();
    if (!path || loading || error) return;
    selected = path[0] === "id" ? users.find(item => item.id === path[1]) : undefined;
    notice = "";
    saveError = undefined;
    editor = undefined;
    transition = undefined;
    removing = undefined;
    issue = undefined;
    if (path.length === 1 && path[0] === "new") return edit();
    if (selected) {
      void loadRole(selected);
      if (path.length === 3 && path[2] === "edit") return edit(selected);
      if (path.length === 3 && selected.id !== currentUserId) {
        if (path[2] === "disable" && selected.status !== "disabled") transition = "disable";
        if (path[2] === "reenable" && selected.status === "disabled") transition = "reenable";
        if (path[2] === "setup" && selected.status === "pending-setup") transition = "setup";
        if ((path[2] === "recovery" || path[2] === "promote" || path[2] === "demote") && selected.status === "active") transition = path[2];
      }
      if (path.length === 4 && path[2] === "remove-access") removing = path[3];
      if (path.length !== 2 && !transition && !removing) route.replace("id", selected.id);
      void focusHeading();
    } else {
      if (path.length) route.replace();
      void focusHeading();
    }
  }

  onMount(() => { void load(); });
</script>

<svelte:window onhashchange={restore} />

{#snippet detailActions()}
  <button onclick={() => selected && route.go("id", selected.id, "edit")}>Edit person</button>
  {#if selected && selected.id !== currentUserId}
    {#if selected.status === "active"}
      <button onclick={() => selected && route.go("id", selected.id, "recovery")}>Issue recovery credential…</button>
      {#if administrator !== undefined}
        {@const change = administrator ? "demote" : "promote"}
        <button onclick={() => selected && route.go("id", selected.id, change)}>{verbs[change]}…</button>
      {/if}
    {/if}
    {#if selected.status === "pending-setup"}
      <button onclick={() => selected && route.go("id", selected.id, "setup")}>{verbs.setup}…</button>
    {/if}
    {#if selected.status === "disabled"}
      <button onclick={() => selected && route.go("id", selected.id, "reenable")}>Enable account…</button>
    {:else}
      <button onclick={() => selected && route.go("id", selected.id, "disable")}>Disable account…</button>
    {/if}
  {/if}
{/snippet}

{#snippet listActions()}
  <button class="primary" onclick={() => route.go("new")} disabled={loading || !!error}>Add person</button>
{/snippet}

{#if editor || selected}
  {@const nested = editor || transition || removing}
  <PageHeader
    title={editor === "add" ? "Add person" : editor === "edit" ? "Edit person" : transition ? verbs[transition] : removing ? "Remove access" : selected?.displayName ?? ""}
    back={{ label: nested && selected ? selected.displayName : "People", go: back, disabled: saving }}
    {notice}
    error={saveError}
    actions={nested ? undefined : detailActions}
  />
  {#if editor}
    <form class="editor narrow" onsubmit={save}>
      <label>Display name <input bind:value={displayName} required maxlength="100" /></label>
      <label>Login <input bind:value={login} required minlength="3" maxlength="254" autocomplete="off" /></label>
      <div class="actions">
        <button type="submit" class="primary" disabled={saving}>{editor === "edit" ? "Save changes" : "Add person"}</button>
        <button type="button" onclick={back} disabled={saving}>Cancel</button>
      </div>
    </form>
  {:else if selected && transition}
    <Confirm label={verbs[transition]} {saving} confirm={applyTransition} cancel={back}>
      {#if transition === "disable"}<strong>{selected.displayName}</strong> will lose the ability to sign in.
      {:else if transition === "setup"}This issues a new one-time setup credential for <strong>{selected.displayName}</strong>. Any earlier setup credential stops working immediately.
      {:else if transition === "recovery"}This issues a new one-time password recovery credential for <strong>{selected.displayName}</strong>. The current password stops working immediately.
      {:else if transition === "promote"}<strong>{selected.displayName}</strong> will be able to manage all people, applications, resources and service accounts.
      {:else if transition === "demote"}<strong>{selected.displayName}</strong> will no longer be able to use this console or the Management API.
      {:else}<strong>{selected.displayName}</strong> will be able to sign in again.{/if}
    </Confirm>
  {:else if selected}
    {#if !removing}
      <dl class="details">
        <dt>Login</dt><dd>{selected.login}</dd>
        <dt>Account ID</dt><dd><code>{selected.id}</code></dd>
        <dt>Status</dt><dd><StatusBadge status={selected.status} /></dd>
        {#if selected.status === "active"}
          <dt>Administrator</dt><dd>{roleError ? errorMessage(roleError) : administrator === undefined ? "Loading…" : administrator ? "Yes" : "No"}</dd>
        {/if}
      </dl>
    {/if}
    {#key `${selected.id}/${removing}`}
      <ResourceAccess {api} target={{ person: selected.id }} {removing} remove={(name) => selected && route.go("id", selected.id, "remove-access", name)} cancel={back} close={closeRemoval} clearNotice={() => { notice = ""; }} />
    {/key}
  {/if}
{:else}
  <PageHeader title="People" actions={listActions} />
  <AsyncPanel {loading} {error} retry={load}>
    <RecordList label="People" detailLabel="login" {route} bind:filter rows={users.map((user) => ({
      id: user.id, name: user.displayName + (user.id === currentUserId ? " (you)" : ""), detail: user.login, status: user.status,
    }))} />
  </AsyncPanel>
{/if}

{#if issue}
  <Secret title={issue.purpose === "setup" ? "Account setup credential" : "Password recovery credential"} value={issue.credential} label="One-time credential" dismiss={() => { issue = undefined; void focusHeading(); }}>
    <p>Share the credential securely with {issue.user.displayName} and send them to <a href="../setup" target="_blank" rel="noreferrer">the account setup page</a>. It expires {formatDate(issue.expiresAt)}.</p>
  </Secret>
{/if}
