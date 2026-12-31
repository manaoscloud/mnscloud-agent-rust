# MNSCloud Agent protocol v1 contracts

These draft 2020-12 schemas describe the protocol envelopes used by `/api/v1/agent/*`. R0
intentionally does not define generic capability payload/result schemas: each capability phase
must add its schema from the real handler it ports. The capability file is an index only and uses
`"schema": null` until then.

Authentication headers

All enrolled callbacks except `POST /enroll` send `X-MNSCloud-Agent-UUID` and
`Authorization: Bearer <runtime-token>`. Enrollment uses its one-time `enrollmentToken` body field.

Envelope notes

- `jobType` is required on complete, fail, and progress requests and selects the API handler.
  It belongs to the request envelope; it must never be copied inside `result`.
- `leaseToken` is conditionally required by fenced job handlers (notably filesystem transfer and
  any future fenced job); it is the exact token returned by leasing.
- Lease requests are bounded by the API at 10. R1 sends `{limit: 1}` because it has one in-flight
  lane; additional lanes may be introduced later.
- Progress `percent` is 0..100 and `message` is at most 500 characters. Fail `errorCode` is at
  most 80 characters and `message` at most 500 characters. The API may clamp/trim values.
- Heartbeat keeps `additionalProperties: true` for forward compatibility, while known fields are
  typed, including `os`, roots/mounts, runtime/module status, addresses, and telemetry.

Additional routes

`POST /api/v1/agent/inventory` is described by `protocol/inventory-request.schema.json`. It
requires `hash`, `collectedAt`, and `os`; the body is limited to 4 MiB, and at most one accepted
inventory is allowed per Agent every five minutes. HTTP outcomes are 200 (accepted), 400
(validation), 401 (authentication), 409 (inventory disabled), 413 (body over 4 MiB), and 429
(too frequent, with `Retry-After`).

`GET /api/v1/agent/jobs/:uuid/download` has no success body schema: it returns 307 Temporary
Redirect with a `Location` header containing a short-lived transfer URL. It returns 400 for a
missing/malformed job UUID and 404 when no transferable file exists for that Agent. Error bodies
use `protocol/error-envelope.schema.json`.

Fixtures

`valid-*.json` files must validate against their adjacent schema. `schema-invalid-*.json` files
are deliberately invalid under the contract and describe values the Rust Agent must never send.
They do not necessarily predict HTTP rejection: the API clamps, trims, or normalizes some input.
Capability fixtures were removed because capability payloads/results are phase-owned.

R3 service and package handlers expose the two Deno capability gates as standalone typed jobs for
the Rust Agent. `linux.service.manage` accepts `{unit, action}` and returns the unit's
`activeState`, `subState`, and `mainPID`; `linux.package.install` accepts `{packages, action}`
(`install` by default, or `check`) and returns the detected Debian/RHEL family, package state, and
bounded command steps. These shapes are intentionally narrow representations of the Deno helper
operations; they do not accept shell commands or arbitrary executable paths.

Source references are embedded in each schema. Protocol routes are in
`mnscloud-api/routes/agentRoute.ts`, controller/service behavior in
`controllers/agentController.ts` and `services/agentRuntimeService.ts`, and Agent builders and
dispatch in `mnscloud-agent/main.ts`. Capability mappings are indexed in
[capabilities.json](capabilities.json).
