<script lang="ts">
  import { onMount } from "svelte";
  import { formatDate, request, RequestError, errorMessage, type AdminRequest, type Session } from "./api";
  import { issued } from "./issued.svelte";
  import { focusHeading } from "./navigation";
  import { mayLeave } from "./unsaved";
  import Secret from "./Secret.svelte";
  import PageHeader from "./PageHeader.svelte";
  import AsyncPanel from "./AsyncPanel.svelte";
  import People from "./People.svelte";
  import Accounts from "./Accounts.svelte";
  import Audit from "./Audit.svelte";
  import Issuer from "./Issuer.svelte";
  import Resources from "./Resources.svelte";
  import Applications from "./Applications.svelte";

  const sections = [
    { id: "overview", label: "Overview", description: "" },
    { id: "people", label: "People", description: "Manage sign-in and account recovery." },
    { id: "applications", label: "Applications", description: "Manage OAuth clients and their redirect URLs." },
    { id: "resources", label: "Resources", description: "Configure token policy for existing APIs and MCP servers." },
    { id: "service-accounts", label: "Service accounts", description: "Manage machine identities and their OAuth credentials." },
    { id: "audit", label: "Audit", description: "Review administrative activity." },
  ] as const;
  type SectionId = (typeof sections)[number]["id"];
  const readSection = () => sections.find(({ id }) => `#${id}` === location.hash.split("/")[0])?.id ?? "overview";
  let section: SectionId = $state(readSection());
  let session: Session | undefined = $state();
  let pending = $state(true);
  let failure: unknown = $state();
  let signingOut = $state(false);
  let logoutError: unknown = $state();

  async function authenticate() {
    pending = true;
    failure = undefined;
    try {
      session = await request<Session>("session");
      const returnTo = sessionStorage.getItem("admin-return-hash");
      sessionStorage.removeItem("admin-return-hash");
      if (!location.hash && returnTo?.startsWith("#")) {
        history.replaceState(null, "", returnTo);
        section = readSection();
      }
    } catch (error) {
      if (!(error instanceof RequestError && error.status === 401)) failure = error;
    } finally {
      pending = false;
    }
  }

  const api: AdminRequest = async (path, options) => {
    try {
      return await request(`../v1/${path}`, options, session?.csrfToken);
    } catch (error) {
      if (error instanceof RequestError && error.status === 401) session = undefined;
      throw error;
    }
  };

  async function signOut() {
    if (!mayLeave()) return;
    signingOut = true;
    logoutError = undefined;
    try {
      await request("logout", { method: "POST" }, session?.csrfToken);
      session = undefined;
    } catch (error) {
      if (error instanceof RequestError && error.status === 401) session = undefined;
      else logoutError = error;
    } finally {
      signingOut = false;
    }
  }

  function dismissIssued() {
    issued.shift();
    void focusHeading();
  }

  async function navigate() {
    const next = readSection();
    if (next === section) return;
    section = next;
    await focusHeading();
    window.scrollTo(0, 0);
  }

  onMount(() => { void authenticate(); });
</script>

<svelte:window onhashchange={navigate} onbeforeunload={(event) => { if (issued.length) event.preventDefault(); }} />

<a class="skip-link" href="#content" onclick={(event) => {
  event.preventDefault();
  document.getElementById("content")?.focus();
}}>Skip to content</a>

<header class="masthead">
  <a class="brand" href="#overview">Nightmoss Identity</a>
  {#if session}
    <div class="session">
      <small>{session.user.displayName}</small>
      <button onclick={signOut} disabled={signingOut}>Sign out</button>
    </div>
  {/if}
</header>

{#if session}
  <div class="shell">
    <nav aria-label="Administration">
      {#each sections as entry (entry.id)}
        <a href={'#' + entry.id} aria-current={section === entry.id ? "page" : undefined}>{entry.label}</a>
      {/each}
    </nav>

    <main id="content" tabindex="-1">
      {#if logoutError}<p class="notice error" role="alert">{errorMessage(logoutError)}</p>{/if}
      {#if section === "overview"}
        <PageHeader title="Overview" />
        <h2>Manage access</h2>
        <div class="directory">
          {#each sections.slice(1, 5) as entry (entry.id)}
            <a href={'#' + entry.id}>
              <strong>{entry.label}</strong>
              <span>{entry.description}</span>
              <span class="directory-indicator" aria-hidden="true">›</span>
            </a>
          {/each}
        </div>
        <details class="issuer-info"><summary>Issuer details</summary><Issuer /></details>
        <Audit {api} compact />
      {:else if section === "people"}
        <People {api} currentUserId={session.user.id} />
      {:else if section === "applications"}
        <Applications {api} />
      {:else if section === "resources"}
        <Resources {api} />
      {:else if section === "service-accounts"}
        <Accounts {api} />
      {:else}
        <Audit {api} />
      {/if}
    </main>
  </div>
{:else}
  <main id="content" tabindex="-1" class="signed-out">
    <h1>Identity administration</h1>
    <AsyncPanel loading={pending} error={failure} retry={authenticate}>
      <p>Sign in with an administrator account to continue.</p>
      <a class="button primary" href="login" onclick={() => sessionStorage.setItem("admin-return-hash", location.hash)}>Sign in</a>
    </AsyncPanel>
  </main>
{/if}

{#each issued.slice(0, 1) as item (item)}
  {#if item.kind === "credential"}
    {@const { credential, expiresAt, purpose, user } = item.credential}
    <Secret title={purpose === "setup" ? "Account setup credential" : "Password recovery credential"} value={credential} label="One-time credential" dismiss={dismissIssued}>
      <p>Share the credential securely with {user.displayName} and send them to <a href="../setup" target="_blank" rel="noreferrer">the account setup page</a>. It expires {formatDate(expiresAt)}.</p>
    </Secret>
  {:else}
    <Secret title={item.title} value={item.secret} label="Client secret" dismiss={dismissIssued}>
      <p>Store it securely with client ID <code>{item.clientId}</code>.</p>
    </Secret>
  {/if}
{/each}
