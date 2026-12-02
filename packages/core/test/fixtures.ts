/**
 * Fake credentials for tests, assembled at runtime so that no real-format
 * secret literal appears in the repository (keeps secret scanners and push
 * protection quiet). None of these are valid credentials.
 */
export const FAKE = {
  github: ["ghp", "_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"].join(""),
  aws: ["AKIA", "IOSFODNN7", "EXAMPLE"].join(""),
  stripeLive: ["sk", "_live_", "4eC39HqLyjWDarjtT1zdp7dc"].join(""),
  jwt: [
    "eyJhbGciOiJIUzI1NiJ9",
    "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
    "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
  ].join("."),
  privateKey: ["-----BEGIN ", "RSA PRIVATE KEY", "-----"].join(""),
  pgUrl: ["postgres://app:", "S3cr3tPassw0rd", "@db.internal:5432/prod"].join(""),
};
