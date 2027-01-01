import { identityPage as layout, type LoginBranding } from "@nightmoss-identity/http-kit/identity-page";
import qrcode from "qrcode-generator";
import type { AuthorizationOption } from "./authorization-details.js";

const escapeHtml = (value: string): string =>
  value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");

/** Inline SVG, so the page needs neither scripts nor an image source in its CSP. */
const qrCode = (value: string): string => {
  const code = qrcode(0, "M");
  code.addData(value);
  code.make();
  const modules = code.getModuleCount();
  const size = modules + 8; // four quiet modules on each side
  let path = "";
  for (let row = 0; row < modules; row += 1)
    for (let column = 0; column < modules; column += 1)
      if (code.isDark(row, column)) path += `M${column + 4} ${row + 4}h1v1h-1z`;
  return `<svg class="qr" role="img" aria-label="QR code for your authenticator app" viewBox="0 0 ${size} ${size}" shape-rendering="crispEdges"><path fill="#fff" d="M0 0h${size}v${size}H0z"/><path fill="#000" d="${path}"/></svg>`;
};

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

/** Shown when a sign-in step cannot continue; always says how to go on. */
export const signInStoppedPage = (input: {
  readonly message: string;
  readonly retryUrl?: string;
}): string =>
  layout(
    "Sign-in stopped",
    `
  <h1>Sign-in stopped</h1>
  <p class="error" role="alert">${escapeHtml(input.message)}</p>
  ${input.retryUrl === undefined
    ? ""
    : `<p><a href="${escapeHtml(input.retryUrl)}">Continue this sign-in</a></p>`}
  <p>${input.retryUrl === undefined ? "Return" : "If that does not work, return"} to the application and sign in again.</p>`,
  );

export const loginPage = (input: {
  readonly branding?: LoginBranding | undefined;
  readonly action: string;
  readonly clientName: string;
  readonly csrf: string;
  readonly login?: string;
  readonly error?: string;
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
    <div class="actions"><button type="submit">Sign in</button></div>
  </form>`, input.branding,
  );

export const throttledPage = (branding?: LoginBranding): string =>
  layout(
    "Too many attempts",
    `
  <h1>Too many attempts</h1>
  <p class="error" role="alert">There were too many failed sign-in attempts. Wait 15 minutes and try again.</p>`, branding,
  );

export const accountSignInPage = (input: {
  readonly branding?: LoginBranding | undefined;
  readonly action: string;
  readonly csrf: string;
  readonly ticket: string;
  readonly login: string;
}): string =>
  layout("Continue sign-in", `
  <h1>Continue sign-in</h1>
  <p>Account: <strong>${escapeHtml(input.login)}</strong></p>
  <form method="post" action="${escapeHtml(input.action)}">
    <input type="hidden" name="csrf" value="${escapeHtml(input.csrf)}">
    <input type="hidden" name="ticket" value="${escapeHtml(input.ticket)}">
    <div class="actions">
      <button type="submit" name="choice" value="continue">Continue</button>
      <button type="submit" class="secondary" name="choice" value="enroll">Set up two-step verification</button>
    </div>
  </form>`, input.branding);

export const secondFactorPage = (input: {
  readonly branding?: LoginBranding | undefined;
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
  </form>`, input.branding,
  );

export const secondFactorEnrollmentPage = (input: {
  readonly branding?: LoginBranding | undefined;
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
  <p>${input.required ? "This deployment requires a second sign-in step. " : ""}Scan this QR code with 1Password or another authenticator app, then enter the code it shows.</p>
  ${qrCode(input.uri)}
  <p class="detail">Can't scan it? Enter this setup key as a one-time password in your app:<br><code class="setup-key">${(input.secret.match(/.{1,4}/gu) ?? []).map((group) => `<span>${escapeHtml(group)}</span>`).join("")}</code></p>
  <p class="detail"><a href="${escapeHtml(input.uri)}">Open in an authenticator app on this device</a></p>
  ${input.error === undefined ? "" : `<p class="error" role="alert">${escapeHtml(input.error)}</p>`}
  <form method="post" action="${escapeHtml(input.action)}">
    <input type="hidden" name="csrf" value="${escapeHtml(input.csrf)}">
    <input type="hidden" name="ticket" value="${escapeHtml(input.ticket)}">
    <label>Code <input name="code" inputmode="numeric" autocomplete="one-time-code" required autofocus maxlength="16"></label>
    <div class="actions"><button type="submit">Turn on</button></div>
  </form>`, input.branding,
  );

export const recoveryCodesPage = (input: {
  readonly branding?: LoginBranding | undefined;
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
  </form>`, input.branding,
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

/** What one resource offers for selection on the consent page. */
export interface ConsentSelection {
  readonly resource: string;
  readonly type: string;
  readonly name: string;
  readonly options: readonly AuthorizationOption[];
}

/** Form field names and values of one selectable entry. */
export const selectionKey = (resource: string, identifier: string): string =>
  JSON.stringify([resource, identifier]);

const actionList = (actions: readonly string[]): string => {
  const words = actions.map((action) => action.replace(/[:_-]+/gu, " "));
  const text =
    words.length < 2
      ? words.join("")
      : `${words.slice(0, -1).join(", ")} and ${words.at(-1)}`;
  return text.charAt(0).toUpperCase() + text.slice(1);
};

const selectionFields = (
  selection: ConsentSelection,
  selected: ReadonlyMap<string, string>,
): string => `
    <fieldset class="choices">
      <legend>What may it use in ${escapeHtml(selection.name)}?</legend>
      ${selection.options
        .map((option) => {
          const key = selectionKey(selection.resource, option.identifier);
          const level = selected.get(key) ?? option.actions.at(-1);
          return `<div class="choice">
        <label><input type="checkbox" name="entry" value="${escapeHtml(key)}"${selected.has(key) ? " checked" : ""}> <span>${escapeHtml(option.name)}</span></label>
        ${
          option.actions.length === 1
            ? `<input type="hidden" name="${escapeHtml(`level ${key}`)}" value="${escapeHtml(option.actions[0] ?? "")}"><span>${escapeHtml(actionList(option.actions))}</span>`
            : `<select name="${escapeHtml(`level ${key}`)}" aria-label="Permission for ${escapeHtml(option.name)}">${option.actions
                .map(
                  (action, index) =>
                    `<option value="${escapeHtml(action)}"${action === level ? " selected" : ""}>${escapeHtml(actionList(option.actions.slice(0, index + 1)))}</option>`,
                )
                .join("")}</select>`
        }
      </div>`;
        })
        .join("")}
    </fieldset>`;

/** Shown when a selection is required but there is nothing to select from. */
export const selectionUnavailablePage = (input: {
  readonly branding?: LoginBranding | undefined;
  readonly clientName: string;
  readonly resourceName: string;
  readonly reason: "refused" | "unavailable" | "nothing-offered";
  readonly retryUrl: string;
  readonly abortUrl: string;
}): string => {
  const name = `<strong>${escapeHtml(input.resourceName)}</strong>`;
  return layout(
    "Access not possible",
    `
  <h1>Access not possible</h1>
  <p class="error" role="alert">${
    input.reason === "unavailable"
      ? `${name} did not answer, so there is nothing to select from. No access was granted.`
      : input.reason === "refused"
        ? `${name} has nothing your account can share. It may not know your account yet. No access was granted.`
        : `${name} has nothing that matches the access <strong>${escapeHtml(input.clientName)}</strong> asked for. No access was granted.`
  }</p>
  <div class="actions">
    <a class="button" href="${escapeHtml(input.retryUrl)}">Try again</a>
    <a class="button secondary" href="${escapeHtml(input.abortUrl)}">Cancel</a>
  </div>`,
    input.branding,
  );
};

export const consentPage = (input: {
  readonly branding?: LoginBranding | undefined;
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
  readonly selections?: readonly ConsentSelection[];
  /** Selected entries by `selectionKey`, each with its highest permission. */
  readonly selected?: ReadonlyMap<string, string>;
  readonly error?: string | undefined;
}): string =>
  layout(
    "Authorize access",
    `
  <h1>Authorize access</h1>
  <p><strong>${escapeHtml(input.clientName)}</strong> is requesting access.</p>
  ${input.error === undefined ? "" : `<p class="error" role="alert">${escapeHtml(input.error)}</p>`}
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
    ${(input.selections ?? []).map((selection) => selectionFields(selection, input.selected ?? new Map())).join("")}
    ${input.selections?.length ? "<p>Your selection applies to this connection only.</p>" : ""}
    <div class="actions">
      <button type="submit">Allow</button>
      <a class="button secondary" href="${escapeHtml(input.abortUrl)}">Deny</a>
    </div>
  </form>`, input.branding,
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
