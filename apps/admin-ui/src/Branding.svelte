<script lang="ts">
  import { onMount } from "svelte";
  import { errorMessage, segment, type AdminRequest, type Branding } from "./api";
  import { markEdited } from "./unsaved";
  import AsyncPanel from "./AsyncPanel.svelte";
  import Confirm from "./Confirm.svelte";

  const MAX_LOGO_BYTES = 64 * 1024;

  let { api, clientId, mode, open, cancel, close }: {
    api: AdminRequest;
    clientId: string;
    /** Undefined shows the current branding. */
    mode?: "edit" | "reset" | undefined;
    open: (mode: "edit" | "reset") => void;
    cancel: () => void;
    close: (notice: string) => void;
  } = $props();
  let saved: Branding = $state({});
  let accentColor = $state("");
  let logo = $state("");
  let logoError = $state("");
  let logoInput: HTMLInputElement | undefined = $state();
  let loading = $state(true);
  let error: unknown = $state();
  let saving = $state(false);
  let saveError: unknown = $state();
  const path = $derived("application-branding?clientId=" + segment(clientId));
  const customized = $derived(!!saved.accentColor || !!saved.logoPngBase64);
  const image = (base64: string) => "data:image/png;base64," + base64;

  async function load() {
    loading = true;
    error = undefined;
    try {
      saved = await api<Branding>(path);
      accentColor = saved.accentColor ?? "";
      logo = saved.logoPngBase64 ?? "";
    } catch (reason) { error = reason; }
    finally { loading = false; }
  }

  async function chooseLogo(event: Event & { currentTarget: HTMLInputElement }) {
    const input = event.currentTarget;
    const file = input.files?.[0];
    logoError = "";
    if (!file) return;
    if (file.type !== "image/png" || file.size > MAX_LOGO_BYTES) {
      logoError = "Choose a PNG file of at most 64 KiB.";
      input.value = "";
      return;
    }
    const bytes = new Uint8Array(await file.arrayBuffer());
    logo = btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(""));
  }

  function removeLogo() {
    markEdited();
    logo = "";
    if (logoInput) logoInput.value = "";
  }

  async function change(reset: boolean) {
    const origin = location.href;
    const color = accentColor.trim();
    saving = true;
    saveError = undefined;
    try {
      await api(path, reset ? { method: "DELETE" } : {
        method: "PUT",
        body: { ...(color ? { accentColor: color } : {}), ...(logo ? { logoPngBase64: logo } : {}) },
      });
      if (location.href === origin) close(reset ? "Branding reset." : "Branding updated.");
    } catch (reason) {
      if (location.href === origin) saveError = reason;
    } finally { saving = false; }
  }

  onMount(() => { void load(); });
</script>

{#if saveError}<p class="notice error" role="alert">{errorMessage(saveError)}</p>{/if}
{#if mode === "reset"}
  <Confirm label="Reset branding" {saving} confirm={() => change(true)} {cancel}>
    The accent color and logo of <strong>{clientId}</strong> will be removed. Its sign-in pages return to the default look.
  </Confirm>
{:else if mode === "edit"}
  <AsyncPanel {loading} {error} retry={load}>
    <form class="editor narrow" onsubmit={(event) => { event.preventDefault(); void change(false); }}>
      <label>Accent color <span class="hint">Six-digit hex color for the main button. Leave empty for the default.</span>
        <input bind:value={accentColor} placeholder="#285A46" pattern="#[0-9a-fA-F]{'{6}'}" maxlength="7" autocomplete="off" />
      </label>
      <label>Logo <span class="hint">PNG, up to 64 KiB.</span><input type="file" bind:this={logoInput} accept="image/png" onchange={chooseLogo} /></label>
      {#if logoError}<p role="alert">{logoError}</p>{/if}
      {#if logo}
        <div class="preview"><img src={image(logo)} alt="Selected logo" /><button type="button" onclick={removeLogo}>Remove logo</button></div>
      {/if}
      <div class="actions">
        <button type="submit" class="primary" disabled={saving}>Save changes</button>
        <button type="button" onclick={cancel} disabled={saving}>Cancel</button>
      </div>
    </form>
  </AsyncPanel>
{:else}
  <div class="section-heading">
    <h2>Sign-in page branding</h2>
    <div class="actions">
      <button onclick={() => open("edit")} disabled={loading || !!error}>Edit branding</button>
      {#if customized}<button onclick={() => open("reset")}>Reset branding…</button>{/if}
    </div>
  </div>
  <AsyncPanel {loading} {error} retry={load}>
    {#if customized}
      <dl class="details">
        <dt>Accent color</dt><dd>{#if saved.accentColor}<span class="swatch" style:background={saved.accentColor}></span> <code>{saved.accentColor}</code>{:else}Default{/if}</dd>
        <dt>Logo</dt><dd>{#if saved.logoPngBase64}<img src={image(saved.logoPngBase64)} alt="Current logo" />{:else}None{/if}</dd>
      </dl>
    {:else}<p class="empty">This application uses the default look.</p>{/if}
  </AsyncPanel>
{/if}

<style>
  img { display: block; max-width: 160px; max-height: 64px; }
  .preview { display: flex; align-items: center; flex-wrap: wrap; gap: 12px; }
  .swatch { display: inline-block; width: 16px; height: 16px; border: 1px solid var(--line); vertical-align: text-bottom; }
</style>
