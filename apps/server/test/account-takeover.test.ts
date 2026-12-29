import assert from "node:assert/strict";
import { test } from "node:test";
import { totpCode } from "@nightmoss-identity/identity-services";
import {
  ADMIN,
  administratorToken,
  bootstrap,
  claims,
  sha256,
  start,
  type Harness,
} from "./support.js";

const VERIFIER = "v".repeat(64);
const CALLBACK = "http://127.0.0.1:53682/callback";
const NEW_PASSWORD = "Victim-Chosen-22-pass";
const FORM = { "content-type": "application/x-www-form-urlencoded" };

/** One browser with its own cookies and address. */
class Browser {
  cookies = new Map<string, string>();

  constructor(
    readonly harness: Harness,
    readonly address = "10.0.0.1",
  ) {}

  /** What an attacker holds after stealing this browser's cookies. */
  stolen(address: string): Browser {
    const copy = new Browser(this.harness, address);
    copy.cookies = new Map(this.cookies);
    return copy;
  }

  async send(url: string, body?: Record<string, string>) {
    const response = await this.harness.app.inject({
      method: body === undefined ? "GET" : "POST",
      url: url.startsWith("http")
        ? new URL(url).pathname + new URL(url).search
        : url,
      remoteAddress: this.address,
      headers: {
        cookie: [...this.cookies].map(([name, value]) => `${name}=${value}`).join("; "),
        ...(body === undefined ? {} : FORM),
      },
      ...(body === undefined
        ? {}
        : { payload: new URLSearchParams(body).toString() }),
    });
    for (const header of [response.headers["set-cookie"] ?? []].flat()) {
      const pair = header.split(";", 1)[0] ?? "";
      const at = pair.indexOf("=");
      this.cookies.set(pair.slice(0, at), pair.slice(at + 1));
    }
    return response;
  }
}

const field = (html: string, name: string): string =>
  new RegExp(`name="${name}" value="([^"]+)"`, "u").exec(html)?.[1] ?? "";

const seedOf = (html: string): string =>
  [...html.matchAll(/<span>([A-Z2-7]{1,4})<\/span>/gu)].map((match) => match[1]).join("");

const authorizationUrl = (harness: Harness, extra: Record<string, string> = {}) =>
  `${harness.base}/auth?${new URLSearchParams({
    response_type: "code",
    client_id: "nightmoss-identity-cli",
    redirect_uri: CALLBACK,
    scope: "identity:users:read identity:users:write",
    resource: `${harness.config.issuer}/v1`,
    state: "s",
    code_challenge: sha256(VERIFIER),
    code_challenge_method: "S256",
    ...extra,
  }).toString()}`;

const submitPassword = async (browser: Browser, password: string) => {
  const begun = await browser.send(authorizationUrl(browser.harness));
  const interaction = String(begun.headers.location);
  const page = await browser.send(interaction);
  const response = await browser.send(`${interaction}/login`, {
    csrf: field(page.body, "csrf"),
    login: ADMIN.login,
    password,
  });
  return { interaction, response };
};

/** Follows redirects and consent; reports "login" when a password is asked. */
const follow = async (
  browser: Browser,
  start: string,
): Promise<"login" | Record<string, string>> => {
  let location = start;
  for (let step = 0; step < 10; step += 1) {
    if (location.startsWith(CALLBACK)) {
      const code = new URL(location).searchParams.get("code");
      assert.ok(code, location);
      const response = await browser.harness.app.inject({
        method: "POST",
        url: `${browser.harness.base}/token`,
        headers: FORM,
        payload: new URLSearchParams({
          grant_type: "authorization_code",
          client_id: "nightmoss-identity-cli",
          code,
          redirect_uri: CALLBACK,
          code_verifier: VERIFIER,
          resource: `${browser.harness.config.issuer}/v1`,
        }).toString(),
      });
      assert.equal(response.statusCode, 200, response.body);
      return response.json() as Record<string, string>;
    }
    const response = await browser.send(location);
    if (response.statusCode === 303) {
      location = String(response.headers.location);
      continue;
    }
    assert.equal(response.statusCode, 200, response.body);
    if (/name="password"/u.test(response.body)) return "login";
    const confirmed = await browser.send(`${location}/confirm`, {
      csrf: field(response.body, "csrf"),
    });
    assert.equal(confirmed.statusCode, 303, confirmed.body);
    location = String(confirmed.headers.location);
  }
  assert.fail(`no result, stopped at ${location}`);
};

const choose = (
  browser: Browser,
  step: Awaited<ReturnType<typeof submitPassword>>,
  choice: "continue" | "enroll",
) =>
  browser.send(`${step.interaction}/second-factor/choice`, {
    csrf: field(step.response.body, "csrf"),
    ticket: field(step.response.body, "ticket"),
    choice,
  });

const signInFully = async (browser: Browser, password: string) => {
  const step = await submitPassword(browser, password);
  assert.equal(step.response.statusCode, 200, step.response.body);
  const chosen = await choose(browser, step, "continue");
  assert.equal(chosen.statusCode, 303, chosen.body);
  const tokens = await follow(browser, String(chosen.headers.location));
  assert.ok(tokens !== "login");
  return tokens;
};

const administrator = async (harness: Harness) => {
  const user = await harness.server.identity.database.reads.users.findByNormalizedLogin(ADMIN.login);
  assert.ok(user);
  return user;
};

const recover = async (harness: Harness) => {
  const { id } = await administrator(harness);
  return harness.server.identity.lifecycle.startPasswordRecovery({ actorId: id, userId: id });
};

/** A server whose client metadata host answers only when released. */
const startWithSlowMetadata = async (t: Parameters<typeof start>[0]) => {
  let release = (): void => undefined;
  let arrived = (): void => undefined;
  const released = new Promise<void>((resolve) => (release = resolve));
  const reached = new Promise<void>((resolve) => (arrived = resolve));
  const harness = await start(t, {
    environment: { IDENTITY_ALLOW_CLIENT_METADATA_DOCUMENTS: "true" },
    fetch: async () => {
      arrived();
      await released;
      return new Response("missing", { status: 404 });
    },
  });
  await bootstrap(harness);
  return {
    harness,
    /**
     * Holds a request open that has already loaded the browser's session.
     * The returned function lets it finish.
     */
    async hold(browser: Browser): Promise<() => Promise<void>> {
      const pending = browser.send(
        authorizationUrl(harness, {
          client_id: "https://attacker.example/slow",
          redirect_uri: "https://attacker.example/cb",
        }),
      );
      await reached;
      return async () => {
        release();
        await pending;
      };
    },
  };
};

test("a stolen session does not survive account recovery, even with a request in flight", async (t) => {
  const { harness, hold } = await startWithSlowMetadata(t);
  const victim = new Browser(harness);
  await signInFully(victim, ADMIN.password);
  const attacker = victim.stolen("10.0.0.66");
  const finishRequest = await hold(attacker);
  const { credential } = await recover(harness);
  await harness.server.identity.lifecycle.redeemCredential({ credential, password: NEW_PASSWORD });
  await finishRequest();

  assert.equal(await follow(attacker, authorizationUrl(harness)), "login");
  // The owner signs in with the new password and stays signed in.
  const tokens = await signInFully(victim, NEW_PASSWORD);
  assert.equal(claims(tokens.access_token ?? "").auth_ver, 3);
  assert.notEqual(await follow(victim, authorizationUrl(harness)), "login");
});

test("a request in flight does not bring a signed-out session back", async (t) => {
  const { harness, hold } = await startWithSlowMetadata(t);
  const victim = new Browser(harness);
  await signInFully(victim, ADMIN.password);
  const attacker = victim.stolen("10.0.0.66");
  const finishRequest = await hold(attacker);
  const page = await victim.send(`${harness.base}/session/end`);
  assert.equal(page.statusCode, 200, page.body);
  const signedOut = await victim.send(`${harness.base}/session/end/confirm`, {
    xsrf: field(page.body, "xsrf"),
    logout: "yes",
  });
  assert.equal(signedOut.statusCode, 303, signedOut.body);
  await finishRequest();
  assert.equal(await follow(attacker, authorizationUrl(harness)), "login");
});

test("a sign-in finished before a recovery cannot be resumed after it", async (t) => {
  const harness = await start(t);
  await bootstrap(harness);
  const attacker = new Browser(harness, "10.0.0.66");
  const step = await submitPassword(attacker, ADMIN.password);
  const chosen = await choose(attacker, step, "continue");
  assert.equal(chosen.statusCode, 303, chosen.body);
  await recover(harness);
  const resumed = await attacker.send(String(chosen.headers.location));
  assert.equal(resumed.statusCode, 400, resumed.body);
  assert.equal(await follow(attacker, authorizationUrl(harness)), "login");
});

test("the management API replaces a setup credential only while setup is pending", async (t) => {
  const harness = await start(t);
  await bootstrap(harness);
  const authorization = `Bearer ${await administratorToken(harness)}`;
  const post = (path: string, payload?: object, headers: Record<string, string> = { authorization }) =>
    harness.app.inject({
      method: "POST",
      url: `${harness.base}/v1/${path}`,
      headers,
      ...(payload === undefined ? {} : { payload }),
    });
  const created = await post("users", { login: "bea@example.test", displayName: "Bea" });
  const { credential: old, user } = created.json() as { credential: string; user: { id: string } };

  assert.equal((await post(`users/${user.id}/setup`, undefined, {})).statusCode, 401);
  const reissued = await post(`users/${user.id}/setup`);
  assert.equal(reissued.statusCode, 200, reissued.body);
  const { credential, purpose } = reissued.json() as { credential: string; purpose: string };
  assert.equal(purpose, "setup");

  const redeem = (value: string) =>
    post("credentials/redeem", { credential: value, password: NEW_PASSWORD }, {});
  assert.equal((await redeem(old)).statusCode, 400);
  const redeemed = await redeem(credential);
  assert.equal(redeemed.statusCode, 200, redeemed.body);
  assert.equal((await post(`users/${user.id}/setup`)).statusCode, 409);
});

test("starting a recovery ends the old password at once", async (t) => {
  const harness = await start(t);
  await bootstrap(harness);
  const { lifecycle, service } = harness.server.identity;
  const { id } = await administrator(harness);
  const { credential } = await recover(harness);

  const attacker = new Browser(harness, "10.0.0.66");
  assert.equal((await submitPassword(attacker, ADMIN.password)).response.statusCode, 401);
  await assert.rejects(
    lifecycle.changePassword({
      userId: id,
      currentPassword: ADMIN.password,
      newPassword: "Attacker-Chosen-1-pass",
    }),
    { code: "invalid_credentials" },
  );

  // The attempts above leave the credential usable for its owner.
  await lifecycle.redeemCredential({ credential, password: NEW_PASSWORD });
  await signInFully(new Browser(harness), NEW_PASSWORD);
  await assert.rejects(
    service.authenticatePassword({ login: ADMIN.login, password: ADMIN.password }),
    { code: "invalid_credentials" },
  );
});

test("disabling and enabling an account does not revive a recovered password", async (t) => {
  const harness = await start(t);
  await bootstrap(harness);
  const { lifecycle, service } = harness.server.identity;
  const actorId = (await administrator(harness)).id;
  const login = "bea@example.test";
  const issued = await lifecycle.createPendingUser({ actorId, login, displayName: "Bea" });
  await lifecycle.redeemCredential({ credential: issued.credential, password: NEW_PASSWORD });
  const userId = (await service.authenticatePassword({ login, password: NEW_PASSWORD })).subject as typeof actorId;
  await lifecycle.startPasswordRecovery({ actorId, userId });
  await lifecycle.disableUser({ actorId, userId });
  await lifecycle.reenableUser({ actorId, userId });
  await assert.rejects(
    service.authenticatePassword({ login, password: NEW_PASSWORD }),
    { code: "invalid_credentials" },
  );
});

test("every second-factor setup gets its own secret", async (t) => {
  const harness = await start(t);
  await bootstrap(harness);
  const enroll = async (browser: Browser) => {
    const step = await submitPassword(browser, ADMIN.password);
    const page = await choose(browser, step, "enroll");
    assert.equal(page.statusCode, 200, page.body);
    const seed = seedOf(page.body);
    assert.equal(seed.length, 32);
    return { interaction: step.interaction, page, seed };
  };
  const confirm = (
    browser: Browser,
    setup: { interaction: string; page: { body: string } },
    code: string,
  ) =>
    browser.send(`${setup.interaction}/second-factor/enroll`, {
      csrf: field(setup.page.body, "csrf"),
      ticket: field(setup.page.body, "ticket"),
      code,
    });
  const step = Math.floor(Date.now() / 30_000);

  const attacker = new Browser(harness, "10.0.0.66");
  const before = await enroll(attacker);
  const victim = new Browser(harness);
  const own = await enroll(victim);
  assert.notEqual(own.seed, before.seed);
  // Neither a later start elsewhere nor a wrong code swaps the shown secret.
  const late = new Browser(harness, "10.0.0.67");
  const after = await enroll(late);
  assert.notEqual(after.seed, own.seed);
  assert.equal((await confirm(victim, own, totpCode(before.seed, step))).statusCode, 401);
  const wrong = await confirm(victim, own, totpCode(after.seed, step));
  assert.equal(wrong.statusCode, 401, wrong.body);
  assert.equal(seedOf(wrong.body), own.seed);
  const done = await confirm(victim, { ...own, page: wrong }, totpCode(own.seed, step));
  assert.equal(done.statusCode, 200, done.body);

  // The setups left open are void and their secrets open nothing.
  assert.equal((await confirm(late, after, totpCode(after.seed, step))).statusCode, 400);
  const again = new Browser(harness, "10.0.0.66");
  const password = await submitPassword(again, ADMIN.password);
  const verify = (seed: string) =>
    again.send(`${password.interaction}/second-factor`, {
      csrf: field(password.response.body, "csrf"),
      ticket: field(password.response.body, "ticket"),
      code: totpCode(seed, step + 1),
    });
  assert.equal((await verify(before.seed)).statusCode, 401);
  assert.equal((await verify(own.seed)).statusCode, 303);
});

test("guessing the current password with a stolen token is throttled per account", async (t) => {
  const harness = await start(t);
  await bootstrap(harness);
  const token = await administratorToken(harness);
  const change = (currentPassword: string, newPassword = NEW_PASSWORD) =>
    harness.app.inject({
      method: "POST",
      url: `${harness.base}/v1/me/password`,
      headers: { authorization: `Bearer ${token}` },
      payload: { currentPassword, newPassword },
    });
  // A rejected new password is not a wrong guess.
  for (let index = 0; index < 11; index += 1)
    assert.equal((await change(ADMIN.password, "all-lower-case-words")).json().code, "weak_password");

  // Sent at once, so that no answer is known when the others arrive.
  const guesses = await Promise.all(
    Array.from({ length: 14 }, (_, index) => change(`Wrong-guess-${index}`)),
  );
  const refused = guesses.filter((response) => response.statusCode === 429);
  assert.equal(refused.length, 4);
  // Not 401: the token is fine, and the console would take 401 for a lost session.
  assert.equal(guesses.filter((response) => response.statusCode === 400 && response.json().code === "invalid_credentials").length, 10);
  assert.equal(refused[0]?.json().code, "rate_limited");
  // Even the right password is refused until the window ends.
  assert.equal((await change(ADMIN.password)).statusCode, 429);
});
