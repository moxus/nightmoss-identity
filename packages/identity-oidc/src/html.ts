const escapeHtml = (value: string): string =>
  value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");

const layout = (title: string, body: string): string => `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(title)}</title>
  <style>
    :root { color-scheme: light dark; font-family: system-ui, sans-serif; }
    body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: #111827; color: #f9fafb; }
    main { width: min(28rem, calc(100% - 2rem)); padding: 2rem; border-radius: .75rem; background: #1f2937; box-shadow: 0 1rem 3rem #0008; }
    h1 { margin-top: 0; }
    label { display: grid; gap: .35rem; margin: 1rem 0; }
    input { font: inherit; padding: .7rem; border: 1px solid #6b7280; border-radius: .4rem; }
    button, a.action { font: inherit; display: inline-block; padding: .7rem 1rem; border: 0; border-radius: .4rem; background: #2563eb; color: white; text-decoration: none; cursor: pointer; }
    button.secondary, a.secondary { background: #4b5563; }
    .actions { display: flex; gap: .75rem; align-items: center; margin-top: 1.5rem; }
    .error { padding: .75rem; border-left: .25rem solid #ef4444; background: #7f1d1d; }
    .detail { overflow-wrap: anywhere; color: #d1d5db; }
    .warning { padding: .75rem; border-left: .25rem solid #f59e0b; background: #78350f; }
    .target { overflow-wrap: anywhere; font-size: 1.1rem; }
    label.inline { display: flex; align-items: center; gap: .5rem; }
    .codes { columns: 2; padding-left: 1.2rem; font-size: 1.05rem; }
    a { color: #93c5fd; }
  </style>
</head>
<body><main>${body}</main></body>
</html>`;

/** Where a redirect really leads: host for web, scheme for native callbacks. */
const redirectHost = (value: string): string => {
  try {
    const url = new URL(value);
    return url.protocol === "https:" || url.protocol === "http:"
      ? url.host
      : `${url.protocol}//${url.host}`;
  } catch {
    return value;
  }
};

export const errorPage = (input: {
  readonly error: string;
  readonly description?: string;
}): string =>
  layout(
    "Request failed",
    `
  <h1>Request failed</h1>
  <p class="error" role="alert">${escapeHtml(input.error)}</p>
  ${input.description === undefined ? "" : `<p class="detail">${escapeHtml(input.description)}</p>`}`,
  );

export const loginPage = (input: {
  readonly action: string;
  readonly clientName: string;
  readonly csrf: string;
  readonly login?: string;
  readonly error?: string;
  /** Offers to set up an authenticator app after this sign-in. */
  readonly offerSecondFactor?: boolean;
}): string =>
  layout(
    "Sign in",
    `
  <h1>Sign in</h1>
  <p>Continue to <strong>${escapeHtml(input.clientName)}</strong>.</p>
  ${input.error === undefined ? "" : `<p class="error" role="alert">${escapeHtml(input.error)}</p>`}
  <form method="post" action="${escapeHtml(input.action)}">
    <input type="hidden" name="csrf" value="${escapeHtml(input.csrf)}">
    <label>Login <input name="login" autocomplete="username" required value="${escapeHtml(input.login ?? "")}"></label>
    <label>Password <input type="password" name="password" autocomplete="current-password" required></label>
    ${input.offerSecondFactor === true ? `<label class="inline"><input type="checkbox" name="enroll" value="on"> Set up two-step verification after signing in</label>` : ""}
    <div class="actions"><button type="submit">Sign in</button></div>
  </form>`,
  );

export const throttledPage = (): string =>
  layout(
    "Too many attempts",
    `
  <h1>Too many attempts</h1>
  <p class="error" role="alert">There were too many failed sign-in attempts. Wait 15 minutes and try again.</p>`,
  );

export const secondFactorPage = (input: {
  readonly action: string;
  readonly csrf: string;
  readonly ticket: string;
  readonly error?: string;
}): string =>
  layout(
    "Two-step verification",
    `
  <h1>Two-step verification</h1>
  <p>Enter the six-digit code from your authenticator app, or one of your recovery codes.</p>
  ${input.error === undefined ? "" : `<p class="error" role="alert">${escapeHtml(input.error)}</p>`}
  <form method="post" action="${escapeHtml(input.action)}">
    <input type="hidden" name="csrf" value="${escapeHtml(input.csrf)}">
    <input type="hidden" name="ticket" value="${escapeHtml(input.ticket)}">
    <label>Code <input name="code" inputmode="numeric" autocomplete="one-time-code" required autofocus maxlength="16"></label>
    <div class="actions"><button type="submit">Verify</button></div>
  </form>`,
  );

export const secondFactorEnrollmentPage = (input: {
  readonly action: string;
  readonly csrf: string;
  readonly ticket: string;
  readonly secret: string;
  readonly uri: string;
  readonly required: boolean;
  readonly error?: string;
}): string =>
  layout(
    "Set up two-step verification",
    `
  <h1>Set up two-step verification</h1>
  <p>${input.required ? "This deployment requires a second sign-in step. " : ""}Add this account to an authenticator app, then enter the code it shows.</p>
  <p class="detail">Setup key<br><strong class="target">${escapeHtml(input.secret.replace(/(.{4})/gu, "$1 ").trim())}</strong></p>
  <p class="detail"><a href="${escapeHtml(input.uri)}">Open in an authenticator app on this device</a></p>
  ${input.error === undefined ? "" : `<p class="error" role="alert">${escapeHtml(input.error)}</p>`}
  <form method="post" action="${escapeHtml(input.action)}">
    <input type="hidden" name="csrf" value="${escapeHtml(input.csrf)}">
    <input type="hidden" name="ticket" value="${escapeHtml(input.ticket)}">
    <label>Code <input name="code" inputmode="numeric" autocomplete="one-time-code" required autofocus maxlength="6"></label>
    <div class="actions"><button type="submit">Turn on</button></div>
  </form>`,
  );

export const recoveryCodesPage = (input: {
  readonly action: string;
  readonly csrf: string;
  readonly ticket: string;
  readonly codes: readonly string[];
}): string =>
  layout(
    "Recovery codes",
    `
  <h1>Save your recovery codes</h1>
  <p>Two-step verification is on. Each of these codes signs you in once if you lose your authenticator. They are shown only now.</p>
  <ul class="codes">${input.codes.map((code) => `<li><code>${escapeHtml(code)}</code></li>`).join("")}</ul>
  <form method="post" action="${escapeHtml(input.action)}">
    <input type="hidden" name="csrf" value="${escapeHtml(input.csrf)}">
    <input type="hidden" name="ticket" value="${escapeHtml(input.ticket)}">
    <div class="actions"><button type="submit">I saved them, continue</button></div>
  </form>`,
  );

const standardPermissions = new Map([
  ["openid", "Sign you in"],
  ["profile", "View your name and username"],
  ["email", "View your email address"],
  ["offline_access", "Keep access when you are away"],
]);

function permissionLabel(scope: string): string {
  const standard = standardPermissions.get(scope);
  if (standard) return standard;
  const words = scope.split(":");
  const action = words.pop();
  const subject = words.join(" ").replace(/[-_]/gu, " ");
  if (subject && action === "read") return "Read " + subject;
  if (subject && action === "write") return "Write " + subject;
  const label = scope.replace(/[:_-]+/gu, " ");
  return label.charAt(0).toUpperCase() + label.slice(1);
}

export const consentPage = (input: {
  readonly action: string;
  readonly abortUrl: string;
  readonly clientName: string;
  readonly clientId: string;
  readonly redirectUri?: string;
  readonly resources: readonly { url: string; name: string | undefined }[];
  readonly descriptions: ReadonlyMap<string, string>;
  /** The client registered itself; nobody vouched for its name. */
  readonly selfRegistered?: boolean;
  readonly scopes: readonly string[];
  readonly csrf: string;
}): string =>
  layout(
    "Authorize access",
    `
  <h1>Authorize access</h1>
  <p><strong>${escapeHtml(input.clientName)}</strong> is requesting access.</p>
  ${
    input.selfRegistered === true
      ? `<p class="warning" role="note">This application registered itself and has not been verified. Its name is whatever it chose to call itself. Only continue if you started this sign-in yourself and recognise the destination below.</p>`
      : ""
  }
  ${input.redirectUri === undefined ? "" : `<p>You will be sent to<br><strong class="target">${escapeHtml(redirectHost(input.redirectUri))}</strong></p>`}
  ${input.resources.map(({ name, url }) => `<p>Access to <strong>${escapeHtml(name?.replace(/[-_]/gu, " ") || redirectHost(url))}</strong></p>`).join("")}
  <ul>${input.scopes.map((scope) => `<li>${escapeHtml(input.descriptions.get(scope) ?? permissionLabel(scope))}</li>`).join("")}</ul>
  <details><summary>Technical details</summary>
    <p class="detail">Client: ${escapeHtml(input.clientId)}</p>
    ${input.redirectUri === undefined ? "" : `<p class="detail">Redirect: ${escapeHtml(input.redirectUri)}</p>`}
    ${input.resources.map(({ url }) => `<p class="detail">Access to: ${escapeHtml(url)}</p>`).join("")}
    <p class="detail">OAuth scopes: ${input.scopes.map(escapeHtml).join(" ")}</p>
  </details>
  <form method="post" action="${escapeHtml(input.action)}">
    <input type="hidden" name="csrf" value="${escapeHtml(input.csrf)}">
    <div class="actions">
      <button type="submit">Allow</button>
      <a class="action secondary" href="${escapeHtml(input.abortUrl)}">Deny</a>
    </div>
  </form>`,
  );

/**
 * RP-initiated logout confirmation. `form` is the provider-generated, empty
 * `op.logoutForm` carrying its one-time xsrf value. When the relying party
 * proved the request with an ID token for the signed-in account, the page
 * confirms automatically; otherwise the person decides explicitly.
 */
export const logoutPage = (input: {
  readonly form: string;
  readonly clientName?: string;
  readonly automaticNonce?: string;
}): string =>
  layout(
    "Sign out",
    input.automaticNonce === undefined
      ? `
  <h1>Sign out</h1>
  <p>${input.clientName === undefined ? "An application" : `<strong>${escapeHtml(input.clientName)}</strong>`} asked to end your sign-in session. Signing out here also ends it for other applications in this browser.</p>
  ${input.form}
  <div class="actions">
    <button autofocus type="submit" form="op.logoutForm" name="logout" value="yes">Sign out</button>
    <button class="secondary" type="submit" form="op.logoutForm">Stay signed in</button>
  </div>`
      : `
  <h1>Signing you out…</h1>
  <p>Ending your sign-in session${input.clientName === undefined ? "" : ` for <strong>${escapeHtml(input.clientName)}</strong>`} and in this browser.</p>
  ${input.form}
  <input type="hidden" form="op.logoutForm" name="logout" value="yes">
  <noscript><div class="actions"><button type="submit" form="op.logoutForm">Continue sign-out</button></div></noscript>
  <script nonce="${escapeHtml(input.automaticNonce)}">document.getElementById("op.logoutForm").submit();</script>`,
  );

export const signedOutPage = (): string =>
  layout(
    "Signed out",
    `
  <h1>Signed out</h1>
  <p role="status">Your sign-in session in this browser has ended. Signing in again requires your credentials.</p>`,
  );
