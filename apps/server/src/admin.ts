#!/usr/bin/env node
/**
 * Offline administration for a Nightmoss Identity deployment. It opens the
 * same storage as the server (run it where the data directory is mounted, for
 * example inside the container) and needs no network login. Access to the
 * data directory is therefore the authorization.
 */
import { createHash, randomBytes } from "node:crypto";
import { createInterface } from "node:readline";
import { identityId, type UserId } from "@nightmoss-identity/identity-core";
import {
  IdentityServiceError,
  normalizeLogin,
} from "@nightmoss-identity/identity-services";
import { ConfigurationError, loadConfig } from "./config.js";
import { openDirectory, type IdentityDirectoryServices } from "./identity.js";

const USAGE = `Usage: idctl <command> [options]

Setup
  bootstrap-admin --login <login> --name <display name>
        Create the first administrator. Reads the password from standard
        input (first line), or prompts for it on a terminal.
  hash-secret [--generate]
        Print the "sha256:" digest for a configured client's secret. Reads the
        secret from standard input, or creates one with --generate.

People (need --as <administrator login>, or IDENTITY_ADMIN_LOGIN)
  user list
  user add --login <login> --name <display name>
        Prints a one-time setup credential for the new person.
  resource access --resource <name> [--mode assigned|all-people]
  user access --login <login>
  user grant --login <login> --resource <name>
  user revoke --login <login> --resource <name>
  user promote --login <login>
        Make an active person an Identity administrator.
  user recover --login <login>
        Prints a one-time recovery credential; resets password and second factor.
  user disable --login <login>
  user enable --login <login>

Machine-to-machine (need --as as above)
  service-account add --name <display name>
  client add --service-account <id> --name <name> --resource <name> --scopes <a,b>
        Prints the client secret exactly once.
  client list --service-account <id>
  client rotate --client <client id>
  client revoke --client <client id>

  resources
        List the resources and scopes this deployment is configured with.
`;

class UsageError extends Error {}

const parse = (argv: readonly string[]) => {
  const words: string[] = [];
  const flags = new Map<string, string | true>();
  for (let index = 0; index < argv.length; index += 1) {
    const value = argv[index] as string;
    if (!value.startsWith("--")) {
      words.push(value);
      continue;
    }
    const next = argv[index + 1];
    if (next === undefined || next.startsWith("--")) flags.set(value.slice(2), true);
    else {
      flags.set(value.slice(2), next);
      index += 1;
    }
  }
  return { words, flags };
};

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
  const { words, flags } = parse(argv);
  const flag = (name: string): string => {
    const value = flags.get(name);
    if (typeof value !== "string" || value.length === 0)
      throw new UsageError(`--${name} is required`);
    return value;
  };
  const command = words.join(" ");
  if (command === "" || flags.has("help")) {
    process.stdout.write(USAGE);
    return;
  }

  if (command === "hash-secret") {
    const secret = flags.has("generate")
      ? randomBytes(32).toString("base64url")
      : await readSecretLine("Client secret: ");
    if (secret.length < 32)
      throw new UsageError("A client secret needs at least 32 characters");
    print({
      ...(flags.has("generate") ? { secret } : {}),
      secretHash: `sha256:${createHash("sha256").update(secret).digest("base64url")}`,
    });
    return;
  }

  const config = loadConfig();
  const directory = await openDirectory(config);
  try {
    await execute(command, directory, flag, flags);
  } finally {
    await directory.close();
  }
};

const execute = async (
  command: string,
  directory: IdentityDirectoryServices,
  flag: (name: string) => string,
  flags: ReadonlyMap<string, string | true>,
): Promise<void> => {
  const userByLogin = async (login: string) => {
    const user = await directory.database.reads.users.findByNormalizedLogin(
      normalizeLogin(login),
    );
    if (user === null) throw new UsageError(`No account with login "${login}"`);
    return user;
  };
  const actor = async (): Promise<UserId> => {
    const login = flags.get("as") ?? process.env.IDENTITY_ADMIN_LOGIN;
    if (typeof login !== "string" || login.length === 0)
      throw new UsageError(
        "--as <administrator login> (or IDENTITY_ADMIN_LOGIN) is required",
      );
    return (await userByLogin(login)).id;
  };
  const serviceAccounts = () => {
    if (directory.serviceAccounts === undefined)
      throw new UsageError(
        "No resource is configured for service accounts. Add one to IDENTITY_CONFIG_FILE.",
      );
    return directory.serviceAccounts;
  };

  switch (command) {
    case "resources": {
      const { items } = await directory.registry.listResources();
      print(items.filter((item) => item.source !== "builtin").map((item) => ({
        name: item.name,
        resource: item.resource,
        audience: item.audience,
        scopes: item.scopes,
        serviceAccountScopes: item.serviceAccountScopes,
        dynamicClientScopes: item.dynamicClientScopes,
      })));
      return;
    }
    case "bootstrap-admin": {
      const login = flag("login");
      const displayName = flag("name");
      const password = await readSecretLine("Password: ");
      const principal = await directory.service.bootstrapAdministrator({
        login,
        displayName,
        password,
      });
      print({ id: principal.subject, login: principal.login });
      return;
    }
    case "user list": {
      const page = await directory.lifecycle.listUsers(await actor(), {
        limit: 200,
      });
      print(page.items);
      return;
    }
    case "user add": {
      const actorId = await actor();
      const issued = await directory.lifecycle.createPendingUser({
        login: flag("login"),
        displayName: flag("name"),
        actorId,
      });
      print({
        id: issued.user.id,
        login: issued.user.login,
        setupCredential: issued.credential,
        expiresAt: issued.expiresAt,
      });
      return;
    }
    case "user recover": {
      const issued = await directory.lifecycle.startPasswordRecovery({
        actorId: await actor(),
        userId: (await userByLogin(flag("login"))).id,
      });
      print({
        id: issued.user.id,
        login: issued.user.login,
        recoveryCredential: issued.credential,
        expiresAt: issued.expiresAt,
      });
      return;
    }
    case "user disable":
    case "user enable": {
      const input = {
        actorId: await actor(),
        userId: (await userByLogin(flag("login"))).id,
      };
      print(
        command === "user disable"
          ? await directory.lifecycle.disableUser(input)
          : await directory.lifecycle.reenableUser(input),
      );
      return;
    }
    case "resource access":
    case "user access": {
      const administrator = await actor();
      if (!await directory.lifecycle.isAdministrator(administrator)) throw new UsageError("Administrator access required");
      if (command === "user access") print(await directory.registry.personAccess((await userByLogin(flag("login"))).id));
      else {
        const name = flag("resource");
        if (flags.has("mode")) await directory.registry.setAccessMode(administrator, name, flag("mode"));
        print(await directory.registry.resourceAccess(name));
      }
      return;
    }
    case "user grant":
    case "user revoke":
      print(await directory.registry.setAssignment(await actor(), flag("resource"), (await userByLogin(flag("login"))).id, command === "user grant"));
      return;
    case "user promote": {
      await directory.lifecycle.assignAdministrator({
        actorId: await actor(),
        userId: (await userByLogin(flag("login"))).id,
      });
      print({ administrator: true });
      return;
    }
    case "service-account add": {
      print(
        await serviceAccounts().createServiceAccount({
          actorId: await actor(),
          displayName: flag("name"),
        }),
      );
      return;
    }
    case "client add": {
      const scopes = flag("scopes")
        .split(",")
        .map((scope) => scope.trim())
        .filter((scope) => scope.length > 0);
      print(
        await serviceAccounts().createClient({
          actorId: await actor(),
          serviceAccountId: identityId<"user">(flag("service-account")),
          clientName: flag("name"),
          resource: flag("resource"),
          scopes,
        }),
      );
      return;
    }
    case "client list": {
      const page = await serviceAccounts().listClients({
        actorId: await actor(),
        serviceAccountId: identityId<"user">(flag("service-account")),
        page: { limit: 200 },
      });
      print(page.items);
      return;
    }
    case "client rotate": {
      print(
        await serviceAccounts().rotateClientSecret({
          actorId: await actor(),
          clientId: flag("client"),
        }),
      );
      return;
    }
    case "client revoke": {
      await serviceAccounts().revokeClient({
        actorId: await actor(),
        clientId: flag("client"),
      });
      print({ revoked: true });
      return;
    }
    default:
      throw new UsageError(`Unknown command "${command}"`);
  }
};

run(process.argv.slice(2)).catch((error: unknown) => {
  if (error instanceof UsageError) {
    process.stderr.write(`${error.message}\n\n${USAGE}`);
    process.exit(2);
  }
  if (error instanceof ConfigurationError || error instanceof IdentityServiceError) {
    process.stderr.write(`${error.message}\n`);
    process.exit(1);
  }
  console.error(error);
  process.exit(1);
});
