import { createAccessTokenValidator } from "@nightmoss-identity/token-validation";
import { loadConfiguration } from "./config.js";
import { createGateway } from "./gateway.js";

const configuration = loadConfiguration(process.env);
const server = createGateway({
  configuration,
  validator: createAccessTokenValidator({
    issuer: configuration.issuer,
    audiences: [configuration.audience],
    algorithms: ["RS256"],
    jwks: { uri: `${configuration.issuer}/jwks` },
  }),
  log: (entry) => console.log(JSON.stringify(entry)),
});

server.listen(configuration.port, configuration.host, () =>
  console.log(
    JSON.stringify({
      event: "gateway.started",
      host: configuration.host,
      port: configuration.port,
      resource: configuration.resource.href,
    }),
  ),
);

for (const signal of ["SIGTERM", "SIGINT"] as const)
  process.once(signal, () => {
    server.close(() => process.exit(0));
    server.closeIdleConnections();
    setTimeout(() => process.exit(0), 5_000).unref();
  });
