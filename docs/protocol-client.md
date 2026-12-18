# Protocol client

The client uses reqwest with rustls, native system roots and Mozilla/webpki roots, and installs the
`ring` crypto provider. It honors the configured HTTP(S) proxy and reqwest's standard proxy
environment variables. JSON responses are capped at 4 MiB, and reported error codes/messages are
limited to 80/500 characters.

The unknown-field verdict is accepted. There is no request-validation middleware for the heartbeat
payload: the route's OpenAPI shape explicitly allows additional properties (`routes/agentRoute.ts:
708-709`), and `AgentRuntimeService.heartbeat` reads known keys directly from `payload` rather than
rejecting the object (`services/agentRuntimeService.ts:820-847`, especially `payload.hostname`,
`payload.version`, and `payload.uptimeSeconds`). The schema independently records this at
`contracts/agent-protocol/v1/protocol/heartbeat-request.schema.json:30-32`. Rust therefore sends
`implementation`, `protocolVersion`, `hardening`, `libc`, and `kernel`; an unknown build date is
omitted rather than emitting an invalid date-time value.

An empty capability object is tolerated: `AgentRuntimeService.heartbeat` only derives capability
names when the key is present (`services/agentRuntimeService.ts:821-823`), and the route accepts an
object with additional properties (`routes/agentRoute.ts:708-709`). R1c sends the registered handler
set, including `mnscloud.agent.update`.

Leases send `limit: 1` and `waitSeconds: 20`; R1 has one in-flight lane and settles that job before
leasing again. Progress, complete, and fail preserve `jobType` and the lease token at the request-envelope level.

`linux.status` verdict: not registered in R1a. The Deno reference has no `linux.status` handler, and
the shared capability index explicitly records it as a feature gate with `denoHandler: null` and
`portedIn: "R3"` (`contracts/agent-protocol/v1/capabilities.json`). Consequently heartbeat
capabilities include the R1c update handler; `linux.status` remains absent until a later phase adds
that real handler.
