import { createJsonLogger, ConfigurationError } from "@promptshield-js/core";
import { loadConfig } from "./configuration/config";
import { createProxyApp } from "./server/app";
import {
  connectPostgres,
  connectRedis,
  migrate,
  type PgHandle,
  type RedisHandle,
} from "./storage/backends";

async function main(): Promise<void> {
  let config;
  try {
    config = loadConfig();
  } catch (err) {
    process.stderr.write(`${err instanceof ConfigurationError ? err.message : String(err)}\n`);
    process.exit(2);
  }
  const logger = createJsonLogger({
    level: config.logLevel,
    bindings: { service: "promptshield-proxy" },
  });

  let redis: RedisHandle | undefined;
  let pg: PgHandle | undefined;
  if (config.redisUrl) {
    try {
      redis = await connectRedis(config.redisUrl, logger);
    } catch (err) {
      // Redis is optional: continue with in-process state (per-instance limits).
      logger.warn("redis unavailable at startup; using in-process state", {
        error: (err as Error).message,
      });
    }
  }
  if (config.databaseUrl) {
    pg = await connectPostgres(config.databaseUrl, logger);
    await migrate(pg.pool, undefined, logger);
  }

  const app = createProxyApp(config, {
    ...(redis ? { redis } : {}),
    ...(pg ? { pg } : {}),
    logger,
  });
  await app.listen();

  let stopping = false;
  const shutdown = (signal: string): void => {
    if (stopping) return;
    stopping = true;
    logger.info("shutting down", { signal, graceMs: config.shutdownGraceMs });
    void (async () => {
      await app.close();
      await redis?.client.quit().catch(() => undefined);
      await pg?.pool.end().catch(() => undefined);
      process.exit(0);
    })();
  };
  process.on("SIGTERM", () => shutdown("SIGTERM"));
  process.on("SIGINT", () => shutdown("SIGINT"));
}

void main();
