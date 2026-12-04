import { createJsonLogger } from "@promptshield-js/core";
import { connectPostgres, migrate } from "./storage/backends";

const url = process.env.DATABASE_URL;
if (!url) {
  process.stderr.write("DATABASE_URL is required\n");
  process.exit(2);
}
const logger = createJsonLogger({ level: "info", bindings: { service: "promptshield-migrate" } });
const pg = await connectPostgres(url, logger);
try {
  const applied = await migrate(pg.pool, undefined, logger);
  logger.info("migrations complete", { applied });
} finally {
  await pg.pool.end();
}
