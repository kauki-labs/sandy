# Invariants: Proxy credential injection

The package-level constitution. Every filed work item inherits these verbatim. Info is lost
across handoffs, and constraints go first, so they live here explicitly, not in chat. These are
package invariants (INV-1 to INV-8); sandy's own invariants keep their names (sandy INV-1, INV-7).

- INV-1: The guest holds no upstream credential, key or client certificate for a profile with `delivery = proxy`. A change that puts one in the guest environment, a guest share or a vsock reply is wrong.
- INV-2: A credential exists only in memory the proxy zeroizes. The runner key rests only in its existing `0600` daemon-user file and is read once by path into memory the proxy zeroizes. Neither is written elsewhere: not to disk, argv, in the environment, in a log line, in a span attribute or in an error string.
- INV-3: The CONNECT path never terminates TLS and no component adds a guest CA. Injection happens only on plain-HTTP base-URL routes the guest chose.
- INV-4: Fail closed. A fetch failure at start means no `READY` and no hypervisor launch. A broker refusal drops the credential at once. A broker error never extends a credential past its own expiry.
- INV-5: The proxy forwards to pinned upstreams only, never follows redirects, strips guest `Authorization` and `Host` headers, and enforces path and method rules for the run's targets. GraphQL stays denied.
- INV-6: The broker decides on every revalidation whether the runner identity may still act. Revalidation makes no upstream call.
- INV-7: A profile that does not opt in (`delivery` not `proxy`) behaves exactly as before this change: staged token, local App-key trust root, key files, free-form `--allow`.
- INV-8: Telemetry never carries a token, key, certificate, request body or a path beyond a route prefix, bounds its cardinality (64 denied targets per run), and never changes a run's outcome when export fails.
