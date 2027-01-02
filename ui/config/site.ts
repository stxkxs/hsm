export const site = {
  name: "HSM",
  description: "Hardware Security Module - Cryptographic Key Management",
  url: "http://localhost:3000",
};

/** The types of key that the server creates. All of them sign. */
export const algorithms = [
  { value: "ED25519", label: "Ed25519" },
  { value: "ECDSA_P256", label: "ECDSA P-256" },
  { value: "ECDSA_P384", label: "ECDSA P-384" },
  { value: "RSA2048", label: "RSA 2048" },
  { value: "RSA3072", label: "RSA 3072" },
  { value: "RSA4096", label: "RSA 4096" },
];

/** The events that the server accepts for a webhook. It refuses every other name. */
export const webhookEvents = [
  { value: "key.created", label: "Key Created" },
  { value: "key.deleted", label: "Key Deleted" },
  { value: "key.rotated", label: "Key Rotated" },
  { value: "key.used", label: "Key Used" },
  { value: "key.exported", label: "Key Exported" },
  { value: "session.created", label: "Session Created" },
  { value: "session.expired", label: "Session Expired" },
  { value: "session.revoked", label: "Session Revoked" },
  { value: "policy.violated", label: "Policy Violated" },
  { value: "policy.updated", label: "Policy Updated" },
  { value: "backup.started", label: "Backup Started" },
  { value: "backup.completed", label: "Backup Completed" },
  { value: "backup.failed", label: "Backup Failed" },
  { value: "system.startup", label: "System Startup" },
  { value: "system.shutdown", label: "System Shutdown" },
  { value: "security.auth_failed", label: "Authentication Failed" },
  { value: "security.authz_denied", label: "Authorization Denied" },
  { value: "security.rate_limited", label: "Rate Limited" },
];
