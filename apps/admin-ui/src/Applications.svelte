<script lang="ts">
  import { focusHeading, sectionNavigation } from "./navigation";
  import { onMount } from "svelte";
  import PageHeader from "./PageHeader.svelte";
  import RecordList from "./RecordList.svelte";
  import AsyncPanel from "./AsyncPanel.svelte";
  import Secret from "./Secret.svelte";
  import Branding from "./Branding.svelte";
  import { segment, sourceLabel, type AdminRequest, type Application, type Page } from "./api";

  const idPattern = String.raw`[A-Za-z0-9][A-Za-z0-9._\-]{2,99}`;

  const route = sectionNavigation("applications");
  let { api }: { api: AdminRequest } = $props();
  let applications: Application[] = $state([]);
  let selected: Application | undefined = $state();
  let editor = $state(false);
  let branding: "edit" | "reset" | undefined = $state();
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
  let filter = $state("");

  const lines = (value: string) => value.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  const base64url = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");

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
    if ((editor || branding) && selected) route.up("id", selected.clientId);
    else route.up();
  }

  function closeBranding(message: string) {
    if (!selected) return;
    branding = undefined;
    route.replace("id", selected.clientId);
    notice = message;
    void focusHeading();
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
      notice = previous ? "Application updated." : "Application added.";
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
    branding = undefined;
    issuedSecret = "";
    if (path.length === 1 && path[0] === "new") return edit();
    if (selected && path.length === 3 && path[2] === "edit" && selected.source === "managed") return edit();
    if (selected && path.length === 3 && path[2] === "branding") branding = "edit";
    else if (selected && path.length === 3 && path[2] === "reset-branding") branding = "reset";
    else if (selected && path.length !== 2) route.replace("id", selected.clientId);
    if (!selected && path.length) route.replace();
    void focusHeading();
  }

  onMount(() => { void load(); });
</script>

<svelte:window onhashchange={restore} />

{#snippet detailActions()}
  <button onclick={() => selected && route.go("id", selected.clientId, "edit")}>Edit application</button>
{/snippet}

{#snippet listActions()}
  <button class="primary" onclick={() => route.go("new")} disabled={loading || !!error}>Add application</button>
{/snippet}

{#if editor || selected}
  <PageHeader
    title={editor ? (selected ? "Edit application" : "Add application") : branding === "edit" ? "Edit branding" : branding ? "Reset branding" : selected?.name ?? ""}
    back={{ label: (editor || branding) && selected ? selected.name : "Applications", go: back, disabled: saving }}
    {notice}
    error={saveError}
    actions={!editor && !branding && selected?.source === "managed" ? detailActions : undefined}
  />
  {#if editor}
    <form class="editor" onsubmit={save}>
      <fieldset>
        <legend>Client details</legend>
        <div class="fields">
          <label>Name <input required bind:value={name} /></label>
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
        <button type="submit" class="primary" disabled={saving}>{selected ? "Save changes" : "Add application"}</button>
        <button type="button" onclick={back} disabled={saving}>Cancel</button>
      </div>
    </form>
  {:else if selected}
    {#if !branding}
    <dl class="details">
      <dt>Client ID</dt><dd><code>{selected.clientId}</code></dd>
      <dt>Application type</dt><dd>{selected.applicationType === "web" ? "Web" : "Native"}</dd>
      <dt>Source</dt><dd>{sourceLabel[selected.source]}</dd>
      <dt>Client authentication</dt><dd>{selected.confidential ? "Client secret" : "Public client"}</dd>
      <dt>Redirect URLs</dt><dd>{#each selected.redirectUris as uri (uri)}<div><code>{uri}</code></div>{/each}</dd>
      <dt>Post-logout redirect URLs</dt><dd>{#each selected.postLogoutRedirectUris as uri (uri)}<div><code>{uri}</code></div>{:else}None{/each}</dd>
    </dl>
    {/if}
    {#key `${selected.clientId}/${branding}`}
      <Branding {api} clientId={selected.clientId} mode={branding} open={(mode) => selected && route.go("id", selected.clientId, mode === "edit" ? "branding" : "reset-branding")} cancel={back} close={closeBranding} />
    {/key}
  {/if}
{:else}
  <PageHeader title="Applications" actions={listActions} />
  <AsyncPanel {loading} {error} retry={load}>
    <RecordList label="Applications" detailLabel="client ID" code {route} bind:filter rows={applications.map((item) => ({
      id: item.clientId, name: item.name, detail: item.clientId, source: sourceLabel[item.source],
    }))} />
  </AsyncPanel>
{/if}

{#if issuedSecret}
  <Secret title="Application client secret" value={issuedSecret} label="Client secret" dismiss={() => { issuedSecret = ""; void focusHeading(); }}>
    <p>Store it securely with client ID <code>{selected?.clientId}</code>.</p>
  </Secret>
{/if}
