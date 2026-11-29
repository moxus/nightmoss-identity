#!/usr/bin/env node
import { buildServer } from "./app.js";
import { ConfigurationError, loadConfig } from "./config.js";

const main = async (): Promise<void> => {
  const config = loadConfig();
  const server = await buildServer(config);
  let closing = false;
  const stop = (signal: string): void => {
    if (closing) return;
    closing = true;
    server.app.log.info({ signal }, "Shutting down");
    server.close().then(
      () => process.exit(0),
      (error: unknown) => {
        console.error(error);
        process.exit(1);
      },
    );
  };
  process.on("SIGTERM", () => stop("SIGTERM"));
  process.on("SIGINT", () => stop("SIGINT"));
  await server.app.listen({ host: config.http.host, port: config.http.port });
};

main().catch((error: unknown) => {
  console.error(
    error instanceof ConfigurationError
      ? `Configuration error: ${error.message}`
      : error,
  );
  process.exit(1);
});
