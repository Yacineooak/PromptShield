import { generateApiKey } from "./authentication/api-keys";

/**
 * Generates a client/admin API key. The key is printed ONCE; only the hash
 * line belongs in configuration (PROMPTSHIELD_API_KEYS / PROMPTSHIELD_ADMIN_KEYS).
 */
const id = process.argv[2] ?? `key-${Date.now().toString(36)}`;
const { key, configEntry } = generateApiKey(id);
process.stdout.write(
  [
    `API key (give to the client, store in a secret manager — shown once):`,
    `  ${key}`,
    ``,
    `Config entry (append to PROMPTSHIELD_API_KEYS or PROMPTSHIELD_ADMIN_KEYS):`,
    `  ${configEntry}`,
    ``,
  ].join("\n"),
);
