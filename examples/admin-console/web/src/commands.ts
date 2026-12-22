// The commands for what the console will not do itself, because the answer
// holds a client secret and a secret never reaches the browser. They are
// shown for copying, with placeholders only: fill them in on your own
// machine. The credential is the root admin key, or a token of a tenant
// administrator, as with any management call.

const placeholders = `# Replace every <...> before running.`;

export const createConfidentialApp = `${placeholders}
curl -sS -X POST "<chabi url>/api/v1/tenants/<tenant id>/applications" \\
  -H "Authorization: Bearer <admin credential>" \\
  -H "Content-Type: application/json" \\
  -d '{"name":"<name>","type":"confidential","redirect_uris":["<redirect uri>"]}'`;

export const rotateSecret = `${placeholders}
curl -sS -X POST "<chabi url>/api/v1/tenants/<tenant id>/applications/<application id>/rotate-secret" \\
  -H "Authorization: Bearer <admin credential>"`;
