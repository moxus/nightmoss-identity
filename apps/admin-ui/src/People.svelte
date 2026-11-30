<script lang="ts">
  import { sectionNavigation } from "./navigation";
  import { onMount, tick } from "svelte";
  import { allPages, errorMessage, formatDate, segment, statusLabel, type AdminRequest, type IssuedCredential, type User } from "./api";
  import ResourceAccess from "./ResourceAccess.svelte";
  import AsyncPanel from "./AsyncPanel.svelte";
  import Secret from "./Secret.svelte";

  const route = sectionNavigation("people");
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
      restore();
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

  function back() {
    if ((editor || transition) && selected) route.up("id", selected.id);
    else route.up();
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
      if (!issue) await focusDetail();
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
      if (operation === "recovery") {
        const issued = await api<IssuedCredential>(path, { method: "POST" });
        if (location.href !== origin) return;
        upsert(issued.user);
        issue = issued;
      } else {
        const saved = await api<User>(path, { method: "POST" });
        if (location.href !== origin) return;
        upsert(saved);
      }
      transition = undefined;
      route.replace("id", selected.id);
      notice = outcomes[operation];
      if (!issue) await focusDetail();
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
    issue = undefined;
    if (path.length === 1 && path[0] === "new") return edit();
    if (selected) {
      if (path.length === 3 && path[2] === "edit") return edit(selected);
      if (path.length === 3 && selected.id !== currentUserId) {
        if (path[2] === "disable" && selected.status !== "disabled") transition = "disable";
        if (path[2] === "reenable" && selected.status === "disabled") transition = "reenable";
        if (path[2] === "recovery" && selected.status === "active") transition = "recovery";
      }
      if (path.length !== 2 && !transition) route.replace("id", selected.id);
      void focusDetail();
    } else {
      if (path.length) route.replace();
      void tick().then(() => listHeading?.focus());
    }
  }

  onMount(() => { void load(); });
</script>

<svelte:window onhashchange={restore} />

{#if editor || selected}
  <button class="back" onclick={back} disabled={saving}>← {(editor || transition) && selected ? selected.displayName : "People"}</button>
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
          <button onclick={back} disabled={saving}>Cancel</button>
        </div>
      </div>
    {:else}
      <div class="actions">
        <button onclick={() => selected && route.go("id", selected.id, "edit")}>Edit person</button>
        {#if selected.id !== currentUserId}
          {#if selected.status === "disabled"}
            <button onclick={() => selected && route.go("id", selected.id, "reenable")}>Enable account…</button>
          {:else}
            <button onclick={() => selected && route.go("id", selected.id, "disable")}>Disable account…</button>
          {/if}
          {#if selected.status === "active"}
            <button onclick={() => selected && route.go("id", selected.id, "recovery")}>Issue recovery credential…</button>
          {/if}
        {/if}
      </div>
    {/if}
  {/if}
{:else}
  <div class="section-heading people-heading">
    <h1 tabindex="-1" bind:this={listHeading}>People</h1>
    <button class="primary" onclick={() => route.go("new")}>Add person</button>
  </div>
  <AsyncPanel {loading} {error} retry={load}>
    {#if users.length > 0}
      <label class="people-search"><span class="sr-only">Find a person</span><input type="search" placeholder="Find by name or login" bind:value={filter} /></label>
    {/if}
    {#if matches.length === 0}
      <p class="empty">{filter ? "No people match this search." : "No people in the directory."}</p>
    {:else}
      <table class="people-table" aria-label="People">
        <thead><tr><th scope="col">Name / login</th><th scope="col">Status</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
        <tbody>
          {#each matches as user (user.id)}
            <tr>
              <td><strong>{user.displayName}{user.id === currentUserId ? " (you)" : ""}</strong><small>{user.login}</small></td>
              <td><span class="badge" class:disabled={user.status === "disabled"}>{statusLabel[user.status]}</span></td>
              <td><a class="record-link" href={route.href("id", user.id)} onclick={(event) => route.follow(event, "id", user.id)} aria-label={'View ' + user.displayName}>View</a></td>
            </tr>
          {/each}
        </tbody>
      </table>
    {/if}
  </AsyncPanel>
{/if}

{#if issue}
  <Secret title={issue.purpose === "setup" ? "Account setup credential" : "Password recovery credential"} value={issue.credential} label="One-time credential" dismiss={() => { issue = undefined; void focusDetail(); }}>
    <p>Share the credential securely with {issue.user.displayName} and send them to <a href="../setup" target="_blank" rel="noreferrer">the account setup page</a>. It expires {formatDate(issue.expiresAt)}.</p>
  </Secret>
{/if}
