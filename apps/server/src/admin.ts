#!/usr/bin/env node
/**
 * Offline administration for a Nightmoss Identity deployment. It opens the
 * same storage as the server (run it where the data directory is mounted, for
 * example inside the container) and needs no network login. Access to the
 * data directory is therefore the authorization.
 */
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { createInterface } from "node:readline";
import {
  clientSecretHash,
  identityId,
  type IdentityAuditEvent,
  type Page,
  type PageRequest,
  type UserId,
} from "@nightmoss-identity/identity-core";
import {
  SigningKeyRotationError,
  type SigningKeyRing,
} from "@nightmoss-identity/identity-oidc";
import {
  IdentityServiceError,
  normalizeLogin,
} from "@nightmoss-identity/identity-services";
import { ConfigurationError, loadConfig } from "./config.js";
import { openDirectory, type IdentityDirectoryServices } from "./identity.js";
import { signingKeyRotation } from "./material.js";

const USAGE = `Usage: idctl <command> [options]

Every command except bootstrap-admin, hash-secret and signing-key acts as an
administrator: pass --as <administrator login> or set IDENTITY_ADMIN_LOGIN.

Setup
  bootstrap-admin --login <login> --name <display name>
        Create the first administrator. Reads the password from standard
        input (first line), or prompts for it on a terminal.

People
  user list
  user show --login <login>
        Also tells whether the person is an administrator.
  user add --login <login> --name <display name>
        Prints a one-time setup credential for the new person.
  user setup --login <login>
        Prints a new setup credential for a person who has not completed setup.
        Earlier ones stop working.
  user update --login <login> [--new-login <login>] [--name <display name>]
  user promote --login <login>
        Make an active person an Identity administrator.
  user demote --login <login>
        Remove the administrator role. The last administrator is protected.
  user recover --login <login>
        Prints a one-time recovery credential. The current password ends now,
        the second factor when the credential is redeemed.
  user disable --login <login>
  user enable --login <login>

Resource access
  user access --login <login>
  user grant --login <login> --resource <name>
  user revoke --login <login> --resource <name>
  resource access --resource <name> [--mode assigned|all-people]

Connections
  connection list --login <login>
        Applications that can still renew their tokens for this person.
  connection end --login <login> --connection <id>
        No new tokens for this connection. Others stay as they are.

Applications
  application list
  application add --client-id <id> --redirect-uri <url> [--name <name>]
        [--type web|native] [--post-logout-redirect-uri <url>] [--confidential]
        Repeat the URL options for several URLs. --confidential creates a
        client secret and prints it exactly once.
  application update --client-id <id> [--name <name>] [--type web|native]
        [--redirect-uri <url>] [--post-logout-redirect-uri <url>]
        [--no-post-logout-redirect-uris] [--public]
        URL options replace the whole list. --public removes the secret.
  application rotate --client-id <id>
        Prints a new client secret exactly once. A public application becomes
        confidential.
  application branding --client-id <id> [--accent-color <#rrggbb>]
        [--logo <PNG file>] [--reset]
        Show or change the look of the sign-in pages.

Resources
  resource list
  resource add --name <name> --url <url> --scopes <a,b> [--audience <audience>]
        [--service-account-scopes <a,b>] [--dynamic-client-scopes <a,b>]
        The audience defaults to the URL. Service accounts may use every scope
        and self-registered clients none unless you say otherwise.
        [--authorization-details-type <type> --authorization-options-url <url>]
        With the last two, people select on the consent page what each
        connection may access. docs/resource-servers.md describes it.
  resource update --name <name> [the options of resource add]
        [--no-authorization-details]
        Scope options replace the whole list; "" empties it.

Machine-to-machine
  service-account list
  service-account add --name <display name>
  service-account disable --service-account <id>
        No new tokens for any of its clients until it is enabled again.
  service-account enable --service-account <id>
  client add --service-account <id> --name <name> --resource <name> --scopes <a,b>
        Prints the client secret exactly once.
  client list --service-account <id>
  client rotate --client <client id>
  client revoke --client <client id>

Signing keys
  The server reads its keys only when it starts: restart it after each step
  that changes them. docs/administration.md describes a whole rotation.
  signing-key list
  signing-key stage
        Create the next key. It is published, but does not sign yet.
  signing-key activate
        Sign with the staged key. The previous one stays published.
  signing-key retire
        Remove the oldest previous key once no token needs it any more.

Other
  audit list [--limit <n>]
        Newest first, 50 events unless --limit says otherwise.
  hash-secret [--generate]
        Print the "sha256:" digest the Management API expects as secretHash.
        Reads the secret from standard input, or creates one with --generate.
`;

const RESOURCE_OPTIONS = [
  "name",
  "url",
  "audience",
  "scopes",
  "service-account-scopes",
  "dynamic-client-scopes",
  "authorization-details-type",
  "authorization-options-url",
];
const APPLICATION_OPTIONS = [
  "client-id",
  "name",
  "type",
  "redirect-uri",
  "post-logout-redirect-uri",
];

/** Every command with the options it accepts besides --as and --help. */
const COMMANDS: Readonly<Record<string, readonly string[]>> = {
  "bootstrap-admin": ["login", "name"],
  "hash-secret": ["generate"],
  "user list": [],
  "user show": ["login"],
  "user add": ["login", "name"],
  "user update": ["login", "new-login", "name"],
  "user promote": ["login"],
  "user demote": ["login"],
  "user setup": ["login"],
  "user recover": ["login"],
  "user disable": ["login"],
  "user enable": ["login"],
  "user access": ["login"],
  "user grant": ["login", "resource"],
  "user revoke": ["login", "resource"],
  "resource access": ["resource", "mode"],
  "resource list": [],
  "resource add": RESOURCE_OPTIONS,
  "resource update": [...RESOURCE_OPTIONS, "no-authorization-details"],
  "connection list": ["login"],
  "connection end": ["login", "connection"],
  "application list": [],
  "application add": [...APPLICATION_OPTIONS, "confidential"],
  "application update": [
    ...APPLICATION_OPTIONS,
    "no-post-logout-redirect-uris",
    "public",
  ],
  "application rotate": ["client-id"],
  "application branding": ["client-id", "accent-color", "logo", "reset"],
  "service-account list": [],
  "service-account add": ["name"],
  "service-account disable": ["service-account"],
  "service-account enable": ["service-account"],
  "client add": ["service-account", "name", "resource", "scopes"],
  "client list": ["service-account"],
  "client rotate": ["client"],
  "client revoke": ["client"],
  "signing-key list": [],
  "signing-key stage": [],
  "signing-key activate": [],
  "signing-key retire": [],
  "audit list": ["limit"],
};
const SWITCHES = new Set([
  "help",
  "generate",
  "confidential",
  "public",
  "reset",
  "no-post-logout-redirect-uris",
  "no-authorization-details",
]);
const REPEATABLE = new Set(["redirect-uri", "post-logout-redirect-uri"]);

class UsageError extends Error {}

/** The options of one command line. */
class Options {
  readonly #values = new Map<string, string[]>();

  public add(name: string, value?: string): void {
    const values = this.#values.get(name) ?? [];
    if (values.length > 0 && !REPEATABLE.has(name))
      throw new UsageError(`--${name} can be given only once`);
    this.#values.set(name, [...values, value ?? ""]);
  }

  public names(): string[] {
    return [...this.#values.keys()];
  }

  public has(name: string): boolean {
    return this.#values.has(name);
  }

  public all(name: string): string[] | undefined {
    return this.#values.get(name);
  }

  public optional(name: string): string | undefined {
    const value = this.#values.get(name)?.[0];
    if (value === "") throw new UsageError(`--${name} must not be empty`);
    return value;
  }

  public required(name: string): string {
    const value = this.optional(name);
    if (value === undefined) throw new UsageError(`--${name} is required`);
    return value;
  }

  /** A comma-separated list; an empty value is an empty list. */
  public list(name: string): string[] | undefined {
    return this.#values
      .get(name)?.[0]
      ?.split(",")
      .map((item) => item.trim())
      .filter((item) => item.length > 0);
  }
}

const parse = (argv: readonly string[]) => {
  const words: string[] = [];
  const options = new Options();
  for (let index = 0; index < argv.length; index += 1) {
    const value = argv[index] as string;
    if (!value.startsWith("--")) {
      words.push(value);
      continue;
    }
    const name = value.slice(2);
    if (SWITCHES.has(name)) {
      options.add(name);
      continue;
    }
    const next = argv[index + 1];
    if (next === undefined || next.startsWith("--"))
      throw new UsageError(`--${name} needs a value`);
    options.add(name, next);
    index += 1;
  }
  return { command: words.join(" "), options };
};

/** Drops the fields that were not given. */
const given = (fields: Record<string, unknown>): Record<string, unknown> =>
  Object.fromEntries(
    Object.entries(fields).filter(([, value]) => value !== undefined),
  );

const allPages = async <T>(
  load: (page: PageRequest) => Promise<Page<T>>,
): Promise<T[]> => {
  const items: T[] = [];
  let after: string | undefined;
  do {
    const page = await load({
      limit: 200,
      ...(after === undefined ? {} : { after }),
    });
    items.push(...page.items);
    after = page.nextCursor;
  } while (after !== undefined);
  return items;
};

const newSecret = (): string => randomBytes(32).toString("base64url");

const readSecretLine = async (prompt: string): Promise<string> => {
  if (!process.stdin.isTTY) {
    let data = "";
    for await (const chunk of process.stdin) data += String(chunk);
    return data.split(/\r?\n/u, 1)[0] ?? "";
  }
  const terminal = createInterface({ input: process.stdin, output: process.stderr });
  process.stderr.write(prompt);
  // Suppress the echo of what is typed.
  (terminal as unknown as { _writeToOutput: () => void })._writeToOutput = () => undefined;
  return new Promise((resolve) => {
    terminal.question("", (answer) => {
      terminal.close();
      process.stderr.write("\n");
      resolve(answer);
    });
  });
};

const print = (value: unknown): void => {
  process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);
};

const run = async (argv: readonly string[]): Promise<void> => {
  const { command, options } = parse(argv);
  if (command === "" || options.has("help")) {
    process.stdout.write(USAGE);
    return;
  }
  const accepted = Object.hasOwn(COMMANDS, command) ? COMMANDS[command] : undefined;
  if (accepted === undefined) throw new UsageError(`Unknown command "${command}"`);
  for (const name of options.names())
    if (name !== "as" && !accepted.includes(name))
      throw new UsageError(`"${command}" has no option --${name}`);

  if (command === "hash-secret") {
    const generate = options.has("generate");
    const secret = generate ? newSecret() : await readSecretLine("Client secret: ");
    if (secret.length < 32)
      throw new UsageError("A client secret needs at least 32 characters");
    print({ ...(generate ? { secret } : {}), secretHash: clientSecretHash(secret) });
    return;
  }

  if (command.startsWith("signing-key ")) {
    print(await changeSigningKeys(command));
    return;
  }

  const directory = await openDirectory(loadConfig());
  try {
    print(await execute(command, directory, options));
  } finally {
    await directory.close();
  }
};

const changeSigningKeys = async (command: string): Promise<unknown> => {
  const signingKeys = signingKeyRotation(loadConfig());
  const ring = await signingKeys.current();
  const described = ({ keys }: SigningKeyRing) =>
    keys.map(({ privateJwk: _secret, ...key }) => key);
  switch (command) {
    case "signing-key list":
      return described(ring);
    case "signing-key stage":
      return { keys: described(await signingKeys.stage()), restartRequired: true };
    case "signing-key activate": {
      const staged = ring.keys.find(({ status }) => status === "staged");
      if (staged === undefined) throw new UsageError("There is no staged signing key");
      return { keys: described(await signingKeys.activate(staged.kid)), restartRequired: true };
    }
    case "signing-key retire": {
      // Keys are kept in the order they were created.
      const previous = ring.keys.find(({ status }) => status === "retiring");
      if (previous === undefined) throw new UsageError("There is no previous signing key");
      return { keys: described(await signingKeys.retire(previous.kid)), restartRequired: true };
    }
    default:
      throw new UsageError(`Unknown command "${command}"`);
  }
};

const execute = async (
  command: string,
  directory: IdentityDirectoryServices,
  options: Options,
): Promise<unknown> => {
  const { lifecycle, registry, serviceAccounts } = directory;

  if (command === "bootstrap-admin") {
    const principal = await directory.service.bootstrapAdministrator({
      login: options.required("login"),
      displayName: options.required("name"),
      password: await readSecretLine("Password: "),
    });
    return { id: principal.subject, login: principal.login };
  }

  const userByLogin = async (login: string) => {
    const user = await directory.database.reads.users.findByNormalizedLogin(
      normalizeLogin(login),
    );
    if (user === null) throw new UsageError(`No account with login "${login}"`);
    return user;
  };
  const target = async (): Promise<UserId> =>
    (await userByLogin(options.required("login"))).id;

  const actorLogin = options.optional("as") ?? process.env.IDENTITY_ADMIN_LOGIN;
  if (actorLogin === undefined || actorLogin === "")
    throw new UsageError(
      "--as <administrator login> (or IDENTITY_ADMIN_LOGIN) is required",
    );
  const actorId = (await userByLogin(actorLogin)).id;
  if (!(await lifecycle.isAdministrator(actorId)))
    throw new UsageError(`"${actorLogin}" is not an active administrator`);

  const accounts = async (kind: "human" | "service") =>
    (await allPages((page) => lifecycle.listUsers(actorId, page))).filter(
      (user) => user.kind === kind,
    );
  const serviceAccount = async (): Promise<UserId> => {
    const user = await lifecycle.getUser(
      actorId,
      identityId<"user">(options.required("service-account")),
    );
    if (user.kind !== "service")
      throw new UsageError(`"${user.id}" is not a service account`);
    return user.id;
  };
  const authorizationDetails = () => {
    const type = options.optional("authorization-details-type");
    const optionsUrl = options.optional("authorization-options-url");
    const remove = options.has("no-authorization-details");
    if (type === undefined && optionsUrl === undefined)
      return remove ? null : undefined;
    if (type === undefined || optionsUrl === undefined || remove)
      throw new UsageError(
        "--authorization-details-type and --authorization-options-url belong together and exclude --no-authorization-details",
      );
    return { type, optionsUrl };
  };
  const resourceFields = () =>
    given({
      resource: options.optional("url"),
      audience: options.optional("audience"),
      scopes: options.list("scopes"),
      serviceAccountScopes: options.list("service-account-scopes"),
      dynamicClientScopes: options.list("dynamic-client-scopes"),
      authorizationDetails: authorizationDetails(),
    });
  const applicationFields = () =>
    given({
      name: options.optional("name"),
      applicationType: options.optional("type"),
      redirectUris: options.all("redirect-uri"),
      postLogoutRedirectUris: options.all("post-logout-redirect-uri"),
    });
  const changes = (fields: Record<string, unknown>) => {
    if (Object.keys(fields).length === 0)
      throw new UsageError(`"${command}" needs at least one change`);
    return fields;
  };

  switch (command) {
    case "user list":
      return accounts("human");
    case "user show": {
      const id = await target();
      return {
        ...(await lifecycle.getUser(actorId, id)),
        administrator: await lifecycle.isAdministrator(id),
      };
    }
    case "user add": {
      const issued = await lifecycle.createPendingUser({
        login: options.required("login"),
        displayName: options.required("name"),
        actorId,
      });
      return {
        id: issued.user.id,
        login: issued.user.login,
        setupCredential: issued.credential,
        expiresAt: issued.expiresAt,
      };
    }
    case "user update": {
      const user = await userByLogin(options.required("login"));
      const login = options.optional("new-login");
      const displayName = options.optional("name");
      changes(given({ login, displayName }));
      return lifecycle.updateUser({
        actorId,
        userId: user.id,
        expectedVersion: user.version,
        ...(login === undefined ? {} : { login }),
        ...(displayName === undefined ? {} : { displayName }),
      });
    }
    case "user promote":
      await lifecycle.assignAdministrator({ actorId, userId: await target() });
      return { administrator: true };
    case "user demote":
      await lifecycle.revokeAdministrator({ actorId, userId: await target() });
      return { administrator: false };
    case "user setup": {
      const issued = await lifecycle.reissueSetupCredential({
        actorId,
        userId: await target(),
      });
      return {
        id: issued.user.id,
        login: issued.user.login,
        setupCredential: issued.credential,
        expiresAt: issued.expiresAt,
      };
    }
    case "user recover": {
      const issued = await lifecycle.startPasswordRecovery({
        actorId,
        userId: await target(),
      });
      return {
        id: issued.user.id,
        login: issued.user.login,
        recoveryCredential: issued.credential,
        expiresAt: issued.expiresAt,
      };
    }
    case "user disable":
      return lifecycle.disableUser({ actorId, userId: await target() });
    case "user enable":
      return lifecycle.reenableUser({ actorId, userId: await target() });
    case "user access":
      return registry.personAccess(await target());
    case "user grant":
    case "user revoke":
      return registry.setAssignment(
        actorId,
        options.required("resource"),
        await target(),
        command === "user grant",
      );

    case "resource access": {
      const name = options.required("resource");
      const mode = options.optional("mode");
      if (mode !== undefined) await registry.setAccessMode(actorId, name, mode);
      return registry.resourceAccess(name);
    }
    case "resource list":
      return (await registry.listResources()).items;
    case "resource add":
      return registry.saveResource(actorId, {
        name: options.required("name"),
        ...resourceFields(),
      });
    case "resource update":
      return registry.saveResource(
        actorId,
        changes(resourceFields()),
        options.required("name"),
      );

    case "connection list":
      return (await registry.connections(await target())).items;
    case "connection end":
      await registry.endConnection(actorId, await target(), options.required("connection"));
      return { ended: true };

    case "application list":
      return (await registry.listApplications()).items;
    case "application add": {
      const clientSecret = options.has("confidential") ? newSecret() : undefined;
      const application = await registry.saveApplication(actorId, {
        clientId: options.required("client-id"),
        ...applicationFields(),
        ...(clientSecret === undefined
          ? {}
          : { secretHash: clientSecretHash(clientSecret) }),
      });
      return clientSecret === undefined
        ? application
        : { ...application, clientSecret };
    }
    case "application update": {
      if (
        options.has("no-post-logout-redirect-uris") &&
        options.has("post-logout-redirect-uri")
      )
        throw new UsageError(
          "Use either --post-logout-redirect-uri or --no-post-logout-redirect-uris",
        );
      return registry.saveApplication(
        actorId,
        changes({
          ...applicationFields(),
          ...(options.has("no-post-logout-redirect-uris")
            ? { postLogoutRedirectUris: [] }
            : {}),
          ...(options.has("public") ? { secretHash: null } : {}),
        }),
        options.required("client-id"),
      );
    }
    case "application rotate": {
      const clientSecret = newSecret();
      const application = await registry.saveApplication(
        actorId,
        { secretHash: clientSecretHash(clientSecret) },
        options.required("client-id"),
      );
      return { ...application, clientSecret };
    }
    case "application branding": {
      const clientId = options.required("client-id");
      const accentColor = options.optional("accent-color");
      const logo = options.optional("logo");
      const changed = accentColor !== undefined || logo !== undefined;
      if (options.has("reset")) {
        if (changed)
          throw new UsageError("--reset cannot be combined with other changes");
        await registry.setApplicationBranding(actorId, clientId);
      } else if (changed) {
        await registry.setApplicationBranding(actorId, clientId, {
          ...(await registry.applicationBranding(clientId)),
          ...(accentColor === undefined ? {} : { accentColor }),
          ...(logo === undefined ? {} : { logoPngBase64: readLogo(logo) }),
        });
      }
      return registry.applicationBranding(clientId);
    }

    case "service-account list":
      return accounts("service");
    case "service-account add":
      return serviceAccounts.createServiceAccount({
        actorId,
        displayName: options.required("name"),
      });
    case "service-account disable":
      return lifecycle.disableUser({ actorId, userId: await serviceAccount() });
    case "service-account enable":
      return lifecycle.reenableUser({ actorId, userId: await serviceAccount() });
    case "client add":
      return serviceAccounts.createClient({
        actorId,
        serviceAccountId: await serviceAccount(),
        clientName: options.required("name"),
        resource: options.required("resource"),
        scopes: options.list("scopes") ?? [],
      });
    case "client list": {
      const serviceAccountId = await serviceAccount();
      return allPages((page) =>
        serviceAccounts.listClients({ actorId, serviceAccountId, page }),
      );
    }
    case "client rotate":
      return serviceAccounts.rotateClientSecret({
        actorId,
        clientId: options.required("client"),
      });
    case "client revoke":
      await serviceAccounts.revokeClient({
        actorId,
        clientId: options.required("client"),
      });
      return { revoked: true };

    case "audit list": {
      const limit = Number(options.optional("limit") ?? 50);
      if (!Number.isSafeInteger(limit) || limit < 1)
        throw new UsageError("--limit must be a positive integer");
      const events: IdentityAuditEvent[] = [];
      let after: string | undefined;
      do {
        const page = await lifecycle.listAuditEvents(actorId, {
          limit: Math.min(200, limit - events.length),
          order: "desc",
          ...(after === undefined ? {} : { after }),
        });
        events.push(...page.items);
        after = page.nextCursor;
      } while (after !== undefined && events.length < limit);
      return events;
    }
    default:
      throw new UsageError(`Unknown command "${command}"`);
  }
};

const readLogo = (path: string): string => {
  try {
    return readFileSync(path).toString("base64");
  } catch {
    throw new UsageError(`The logo file "${path}" could not be read`);
  }
};

run(process.argv.slice(2)).catch((error: unknown) => {
  if (error instanceof UsageError) {
    process.stderr.write(`${error.message}\n\n${USAGE}`);
    process.exit(2);
  }
  if (
    error instanceof ConfigurationError ||
    error instanceof IdentityServiceError ||
    error instanceof SigningKeyRotationError
  ) {
    process.stderr.write(`${error.message}\n`);
    process.exit(1);
  }
  console.error(error);
  process.exit(1);
});
