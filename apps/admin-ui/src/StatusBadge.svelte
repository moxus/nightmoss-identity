<script lang="ts">
  import { statusLabel, type User } from "./api";

  let { status }: { status: User["status"] } = $props();
</script>

<span class="badge" class:disabled={status === "disabled"}>{statusLabel[status]}</span>
