<script lang="ts">
  import { onMount } from "svelte";
  import AsyncPanel from "./AsyncPanel.svelte";
  import { request } from "./api";

  interface Metadata {
    issuer: string;
    registration_endpoint?: string;
    client_id_metadata_document_supported?: boolean;
  }

  interface KeySet {
    keys: { kid?: string }[];
  }

  let metadata: Metadata | undefined = $state();
  let keyIds: string[] = $state([]);
  let loading = $state(true);
  let error: unknown = $state();

  async function load() {
    loading = true;
    error = undefined;
    try {
      const [discovery, jwks] = await Promise.all([
        request<Metadata>("../.well-known/openid-configuration"),
        request<KeySet>("../jwks"),
      ]);
      metadata = discovery;
      keyIds = jwks.keys.flatMap((key) => key.kid === undefined ? [] : [key.kid]);
    } catch (reason) {
      error = reason;
    } finally {
      loading = false;
    }
  }

  onMount(() => { void load(); });
</script>

<section aria-labelledby="issuer-heading">
  <div class="section-heading">
    <h2 id="issuer-heading">Issuer</h2>
    <a href="../.well-known/openid-configuration">OpenID configuration</a>
  </div>
  <AsyncPanel {loading} {error} retry={load}>
    {#if metadata}
      <dl class="details">
        <dt>Issuer URL</dt><dd><code>{metadata.issuer}</code></dd>
        <dt>Dynamic client registration</dt><dd>{metadata.registration_endpoint ? "Advertised" : "Unavailable"}</dd>
        <dt>Client metadata documents</dt><dd>{metadata.client_id_metadata_document_supported ? "Advertised" : "Unavailable"}</dd>
        <dt>Public signing key IDs</dt>
        <dd>{#each keyIds as keyId}<div><code>{keyId}</code></div>{:else}No key IDs published{/each}</dd>
      </dl>
    {/if}
  </AsyncPanel>
</section>
