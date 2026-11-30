<script lang="ts">
  import { onMount, tick } from "svelte";
  import { request, RequestError, errorMessage, type AdminRequest, type Session } from "./api";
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
  const title = $derived(sections.find(({ id }) => id === section)?.label);
  let session: Session | undefined = $state();
  let pending = $state(true);
  let failure: unknown = $state();
  let signingOut = $state(false);
  let logoutError: unknown = $state();
  let content: HTMLElement | undefined = $state();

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

  async function navigate() {
    const next = readSection();
    if (next === section) return;
    section = next;
    await tick();
    content?.querySelector("h1")?.focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }

  onMount(() => { void authenticate(); });
</script>

<svelte:window onhashchange={navigate} />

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

    <main id="content" tabindex="-1" bind:this={content}>
      {#if logoutError}<p class="notice error" role="alert">{errorMessage(logoutError)}</p>{/if}
      {#if section !== "people"}
      <div class="page-heading">
        <h1 tabindex="-1">{section === "overview" ? "Identity administration" : section === "resources" ? "Protected resources" : title}</h1>
        {#if section === "overview"}
          <p>Manage access for people, applications, and automated services.</p>
        {/if}
      </div>
      {/if}

      {#if section === "overview"}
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
