<script lang="ts">
  import { onMount, tick } from "svelte";
  import { allPages, errorMessage, formatDate, segment, statusLabel, type AdminRequest, type IssuedCredential, type User } from "./api";
  import ResourceAccess from "./ResourceAccess.svelte";
  import AsyncPanel from "./AsyncPanel.svelte";
  import Secret from "./Secret.svelte";

  let { api, currentUserId }: { api: AdminRequest; currentUserId: string } = $props();
  let users: User[] = $state([]);
  let loading = $state(true);
  let error: unknown = $state();
  let selected: User | undefined = $state();
  let editor: "add" | "edit" | undefined = $state();
  let transition: "disable" | "reenable" | "recovery" | undefined = $state();
  let displayName = $state("");
  let login = $state("");
  let filter = $state("");
  let issue: IssuedCredential | undefined = $state();
  let saving = $state(false);
  let saveError: unknown = $state();
  let notice = $state("");
  let detailHeading: HTMLHeadingElement | undefined = $state();
  let listHeading: HTMLHeadingElement | undefined = $state();
  const matches = $derived(users.filter((user) => `${user.displayName} ${user.login}`.toLowerCase().includes(filter.trim().toLowerCase())));
  const verbs = { disable: "Disable account", reenable: "Enable account", recovery: "Issue recovery credential" };
  const outcomes = { disable: "Account disabled.", reenable: "Account enabled.", recovery: "Recovery credential issued." };

  async function load() {
    loading = true;
    error = undefined;
    try {
      users = (await allPages<User>(api, "users")).filter((user) => user.kind === "human");
    } catch (reason) {
      error = reason;
    } finally {
      loading = false;
    }
  }

  async function focusDetail() {
    await tick();
    detailHeading?.focus();
  }

  function edit(user?: User) {
    notice = "";
    saveError = undefined;
    transition = undefined;
    editor = user ? "edit" : "add";
    displayName = user?.displayName ?? "";
    login = user?.login ?? "";
    void focusDetail();
  }

  function open(user: User) {
    selected = user;
    notice = "";
    saveError = undefined;
    void focusDetail();
  }

  async function back() {
    if (editor && selected) {
      editor = undefined;
      saveError = undefined;
      await focusDetail();
      return;
    }
    editor = undefined;
    selected = undefined;
    transition = undefined;
    notice = "";
    saveError = undefined;
    await tick();
    listHeading?.focus();
  }

  function upsert(user: User) {
    users = users.some(({ id }) => id === user.id)
      ? users.map((item) => item.id === user.id ? user : item)
      : [...users, user];
    selected = user;
  }

  async function save(event: SubmitEvent) {
    event.preventDefault();
    saving = true;
    saveError = undefined;
    const body = { login: login.trim(), displayName: displayName.trim() };
    try {
      if (editor === "edit" && selected) {
        upsert(await api<User>(`users/${segment(selected.id)}`, { method: "PATCH", version: selected.version, body }));
        notice = "Person updated.";
      } else {
        const issued = await api<IssuedCredential>("users", { method: "POST", body });
        upsert(issued.user);
        issue = issued;
        notice = "Person added.";
      }
      editor = undefined;
      if (!issue) await focusDetail();
    } catch (reason) {
      saveError = reason;
    } finally {
      saving = false;
    }
  }

  async function applyTransition() {
    if (!selected || !transition) return;
    saving = true;
    saveError = undefined;
    const operation = transition;
    const path = `users/${segment(selected.id)}/${operation}`;
    try {
      if (operation === "recovery") {
        const issued = await api<IssuedCredential>(path, { method: "POST" });
        upsert(issued.user);
        issue = issued;
      } else upsert(await api<User>(path, { method: "POST" }));
      transition = undefined;
      notice = outcomes[operation];
      if (!issue) await focusDetail();
    } catch (reason) {
      saveError = reason;
    } finally {
      saving = false;
    }
  }

  onMount(() => { void load(); });
</script>

{#if editor || selected}
  <button class="back" onclick={back} disabled={saving}>← {editor && selected ? selected.displayName : "People"}</button>
  <h1 tabindex="-1" bind:this={detailHeading}>{editor === "add" ? "Add person" : editor === "edit" ? "Edit person" : selected?.displayName}</h1>
  {#if notice}<p role="status">{notice}</p>{/if}
  {#if saveError}<p class="notice error" role="alert">{errorMessage(saveError)}</p>{/if}
  {#if editor}
    <form class="editor narrow" onsubmit={save}>
      <label>Display name <input bind:value={displayName} required maxlength="100" /></label>
      <label>Login <input bind:value={login} required minlength="3" maxlength="254" autocomplete="off" /></label>
      <div class="actions">
        <button type="submit" class="primary" disabled={saving}>{editor === "edit" ? "Save changes" : "Create account"}</button>
        <button type="button" onclick={back} disabled={saving}>Cancel</button>
      </div>
    </form>
  {:else if selected}
    <dl class="details">
      <dt>Login</dt><dd>{selected.login}</dd>
      <dt>Account ID</dt><dd><code>{selected.id}</code></dd>
      <dt>Status</dt><dd><span class="badge" class:disabled={selected.status === "disabled"}>{statusLabel[selected.status]}</span></dd>
    </dl>
    {#key selected.id}<ResourceAccess {api} target={{ person: selected.id }} />{/key}
    {#if transition}
      <div class="notice">
        <p>{transition === "disable" ? "This person will lose the ability to sign in." : transition === "recovery" ? "This issues a new one-time password recovery credential." : "This person will be able to sign in again."}</p>
        <div class="actions">
          <button class="primary" onclick={applyTransition} disabled={saving}>{verbs[transition]}</button>
          <button onclick={() => { transition = undefined; saveError = undefined; void focusDetail(); }} disabled={saving}>Cancel</button>
        </div>
      </div>
    {:else}
      <div class="actions">
        <button onclick={() => edit(selected)}>Edit person</button>
        {#if selected.id !== currentUserId}
          {#if selected.status === "disabled"}
            <button onclick={() => { transition = "reenable"; }}>Enable account…</button>
          {:else}
            <button onclick={() => { transition = "disable"; }}>Disable account…</button>
          {/if}
          {#if selected.status === "active"}
            <button onclick={() => { transition = "recovery"; }}>Issue recovery credential…</button>
          {/if}
        {/if}
      </div>
    {/if}
  {/if}
{:else}
  <p>Manage the people who can sign in to this issuer.</p>
  <div class="section-heading">
    <h2 tabindex="-1" bind:this={listHeading}>Directory</h2>
    <button class="primary" onclick={() => edit()}>Add person</button>
  </div>
  <AsyncPanel {loading} {error} retry={load}>
    {#if users.length > 0}<label class="search">Find a person <input type="search" placeholder="Name or login" bind:value={filter} /></label>{/if}
    {#if matches.length === 0}<p class="empty">{filter ? "No people match this search." : "No people in the directory."}</p>{/if}
    <ul class="records">
      {#each matches as user (user.id)}
        <li>
          <div class="record-content">
            <strong>{user.displayName}{user.id === currentUserId ? " (you)" : ""}</strong>
            <small>{user.login}</small>
          </div>
          <span class="badge" class:disabled={user.status === "disabled"}>{statusLabel[user.status]}</span>
          <button onclick={() => open(user)} aria-label={'View ' + user.displayName}>View</button>
        </li>
      {/each}
    </ul>
  </AsyncPanel>
{/if}

{#if issue}
  <Secret title={issue.purpose === "setup" ? "Account setup credential" : "Password recovery credential"} value={issue.credential} label="One-time credential" dismiss={() => { issue = undefined; void focusDetail(); }}>
    <p>Share the credential securely with {issue.user.displayName} and send them to <a href="../setup" target="_blank" rel="noreferrer">the account setup page</a>. It expires {formatDate(issue.expiresAt)}.</p>
  </Secret>
{/if}
