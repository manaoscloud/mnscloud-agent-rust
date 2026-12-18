# MNSCloud Agent protocol v1 contracts

These draft 2020-12 schemas describe the `/api/v1/agent/*` callbacks implemented by the current
API and sent by the Deno Agent. Source references are embedded in every schema's `$comment`.
Unknown top-level heartbeat and job fields remain allowed where the API forwards or ignores them;
job-specific handlers validate their own payloads after leasing.

## Authentication headers

All enrolled callbacks except `POST /enroll` send:

- `X-MNSCloud-Agent-UUID`: the enrolled Agent UUID, lowercase UUID syntax.
- `Authorization`: `Bearer <runtime-token>`, issued by `POST /agent/enroll`.

Enrollment uses its one-time `enrollmentToken` body field and does not use the runtime headers.
Tokens, hostnames, and addresses in fixtures are deliberately synthetic.

## Fixtures

Each schema has one `valid-*.json` and one `invalid-*.json` fixture under
`fixtures/protocol` or `fixtures/capabilities`. The Rust dev-only contract crate validates them
with the pinned `jsonschema` crate. The future Deno Agent test suite should load the same JSON files
and compile the adjacent schema with a draft-2020-12 validator; it should assert every valid fixture
passes and every invalid fixture fails, without copying the fixtures into the Agent repository.

Protocol routes: `mnscloud-api/routes/agentRoute.ts`, `controllers/agentController.ts`,
`services/agentRuntimeService.ts`. Agent request builders and dispatch: `mnscloud-agent/main.ts`.
Capability-to-job mappings are indexed in [capabilities.json](capabilities.json).

