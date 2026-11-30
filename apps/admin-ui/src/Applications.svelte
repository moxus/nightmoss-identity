<script lang="ts">
  import { sectionNavigation } from "./navigation";
  import { onMount, tick } from "svelte";
  import AsyncPanel from "./AsyncPanel.svelte";
  import Secret from "./Secret.svelte";
  import { errorMessage, segment, sourceLabel, type AdminRequest, type Application, type Page } from "./api";

  const idPattern = String.raw`[A-Za-z0-9][A-Za-z0-9._\-]{2,99}`;

  const route = sectionNavigation("applications");
  let { api }: { api: AdminRequest } = $props();
  let applications: Application[] = $state([]);
  let selected: Application | undefined = $state();
  let editor = $state(false);
  let loading = $state(true);
  let error: unknown = $state();
  let saving = $state(false);
  let saveError: unknown = $state();
  let notice = $state("");
  let clientId = $state("");
  let name = $state("");
  let applicationType: Application["applicationType"] = $state("web");
  let redirectUris = $state("");
  let postLogoutRedirectUris = $state("");
  let secretPolicy: "keep" | "generate" | "public" = $state("public");
  let issuedSecret = $state("");
  let heading: HTMLHeadingElement | undefined = $state();

  const lines = (value: string) => value.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  const base64url = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");

  async function focusHeading() {
    await tick();
    heading?.focus();
  }

  async function load() {
    loading = true;
    error = undefined;
    try {
      applications = (await api<Page<Application>>("applications")).items;
    } catch (reason) {
      error = reason;
    } finally {
      loading = false;
      restore();
    }
  }

  function edit() {
    clientId = selected?.clientId ?? "";
    name = selected?.name ?? "";
    applicationType = selected?.applicationType ?? "web";
    redirectUris = selected?.redirectUris.join("\n") ?? "";
    postLogoutRedirectUris = selected?.postLogoutRedirectUris.join("\n") ?? "";
    secretPolicy = selected ? "keep" : "public";
    saveError = undefined;
    notice = "";
    editor = true;
    void focusHeading();
  }

  function back() {
    if (editor && selected) route.up("id", selected.clientId);
    else route.up();
  }

  async function save(event: SubmitEvent) {
    event.preventDefault();
    const origin = location.href;
    saving = true;
    saveError = undefined;
    try {
      const previous = selected;
      let newSecret = "";
      let secretHash: string | null | undefined;
      if (secretPolicy === "public" && previous?.confidential) secretHash = null;
      if (secretPolicy === "generate") {
        newSecret = base64url(crypto.getRandomValues(new Uint8Array(32)));
        const fingerprint = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(newSecret));
        secretHash = `sha256:${base64url(new Uint8Array(fingerprint))}`;
      }
      const body = {
        name: name.trim(),
        applicationType,
        redirectUris: lines(redirectUris),
        postLogoutRedirectUris: lines(postLogoutRedirectUris),
        ...(secretHash === undefined ? {} : { secretHash }),
      };
      const saved = previous
        ? await api<Application>(`applications/${segment(previous.clientId)}`, { method: "PATCH", body: { ...body, version: previous.version } })
        : await api<Application>("applications", { method: "POST", body: { ...body, clientId: clientId.trim() } });
      if (location.href !== origin) return;
      applications = previous
        ? applications.map((item) => item.clientId === saved.clientId ? saved : item)
        : [...applications, saved];
      route.replace("id", saved.clientId);
      selected = saved;
      editor = false;
      notice = previous ? "Application updated." : "Application registered.";
      issuedSecret = newSecret;
      if (!issuedSecret) void focusHeading();
    } catch (reason) {
      if (location.href === origin) saveError = reason;
    } finally {
      saving = false;
    }
  }

  function restore() {
    const path = route.parts();
    if (!path || loading || error) return;
    selected = path[0] === "id" ? applications.find(item => item.clientId === path[1]) : undefined;
    notice = "";
    saveError = undefined;
    editor = false;
    issuedSecret = "";
    if (path.length === 1 && path[0] === "new") return edit();
    if (selected && path.length === 3 && path[2] === "edit" && selected.source === "managed") return edit();
    if (selected && path.length !== 2) route.replace("id", selected.clientId);
    if (!selected && path.length) route.replace();
    void focusHeading();
  }

  onMount(() => { void load(); });
</script>

<svelte:window onhashchange={restore} />

{#if editor || selected}
  <button class="back" onclick={back} disabled={saving}>← {editor && selected ? selected.name : "Applications"}</button>
  <h1 tabindex="-1" bind:this={heading}>{editor ? (selected ? "Edit application" : "Register application") : selected?.name}</h1>
  {#if notice}<p role="status">{notice}</p>{/if}
  {#if saveError}<p class="notice error" role="alert">{errorMessage(saveError)}</p>{/if}
  {#if editor}
    <form class="editor" onsubmit={save}>
      <fieldset>
        <legend>Client details</legend>
        <div class="fields">
          <label>Application name <input required bind:value={name} /></label>
          <label>Client ID <input required minlength="3" maxlength="100" pattern={idPattern} readonly={!!selected} bind:value={clientId} /></label>
        </div>
        <label>Application type
          <select bind:value={applicationType}>
            <option value="web">Web</option>
            <option value="native">Native</option>
          </select>
        </label>
        <label>Redirect URLs <span class="hint">One per line. Use the exact callback URLs the application sends.</span><textarea rows="3" required bind:value={redirectUris}></textarea></label>
        <label>Post-logout redirect URLs <span class="hint">Optional, one per line.</span><textarea rows="2" bind:value={postLogoutRedirectUris}></textarea></label>
      </fieldset>
      <fieldset>
        <legend>Client authentication</legend>
        <label>Secret policy
          <select bind:value={secretPolicy}>
            {#if selected}<option value="keep">Keep {selected.confidential ? "current secret" : "public client"}</option>{/if}
            {#if !selected || selected.confidential}<option value="public">{selected ? "Remove secret and make public" : "Public client (no secret)"}</option>{/if}
            <option value="generate">{selected?.confidential ? "Replace current secret" : "Generate client secret"}</option>
          </select>
        </label>
        {#if selected?.confidential && secretPolicy !== "keep"}
          <p class="notice">Saving invalidates the current client secret.</p>
        {:else if secretPolicy === "generate"}
          <p>Use a client secret only for an application that can store credentials securely.</p>
        {/if}
      </fieldset>
      <div class="actions">
        <button type="submit" class="primary" disabled={saving}>{selected ? "Save changes" : "Register application"}</button>
        <button type="button" onclick={back} disabled={saving}>Cancel</button>
      </div>
    </form>
  {:else if selected}
    <dl class="details">
      <dt>Client ID</dt><dd><code>{selected.clientId}</code></dd>
      <dt>Application type</dt><dd>{selected.applicationType === "web" ? "Web" : "Native"}</dd>
      <dt>Registration source</dt><dd>{sourceLabel[selected.source]}</dd>
      <dt>Client authentication</dt><dd>{selected.confidential ? "Client secret" : "Public client"}</dd>
      <dt>Redirect URLs</dt><dd>{#each selected.redirectUris as uri (uri)}<div><code>{uri}</code></div>{/each}</dd>
      <dt>Post-logout redirect URLs</dt><dd>{#each selected.postLogoutRedirectUris as uri (uri)}<div><code>{uri}</code></div>{:else}None{/each}</dd>
    </dl>
    {#if selected.source === "managed"}<button class="primary more" onclick={() => selected ? route.go("id", selected.clientId, "edit") : route.go("new")}>Edit application</button>{/if}
  {/if}
{:else}
  <p>Review the OAuth clients registered with this issuer and configure how managed applications sign in.</p>
  <div class="section-heading">
    <h2 tabindex="-1" bind:this={heading}>Registered clients</h2>
    <button class="primary" onclick={() => selected ? route.go("id", selected.clientId, "edit") : route.go("new")} disabled={loading}>Register application</button>
  </div>
  <AsyncPanel {loading} {error} retry={load}>
    {#if applications.length === 0}<p class="empty">No applications registered.</p>{/if}
    <ul class="records">
      {#each applications as item (item.clientId)}
        <li>
          <div class="record-content"><strong>{item.name}</strong><small><code>{item.clientId}</code></small></div>
          <span class="badge">{sourceLabel[item.source]}</span>
          <a class="record-link" href={route.href("id", item.clientId)} onclick={(event) => route.follow(event, "id", item.clientId)} aria-label={'View ' + item.name}>View</a>
        </li>
      {/each}
    </ul>
  </AsyncPanel>
{/if}

{#if issuedSecret}
  <Secret title="Application client secret" value={issuedSecret} label="Client secret" dismiss={() => { issuedSecret = ""; void focusHeading(); }}>
    <p>Store it securely with client ID <code>{selected?.clientId}</code>.</p>
  </Secret>
{/if}
