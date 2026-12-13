# Worker supervisor

The local Unix socket owns dispatch and expiry. The link only forwards authenticated requests. Check both binaries when request framing changes.

Keep `cells-core`, `cells-runtime` beside this checkout. Use `./check fast` while iterating and `./check` before handoff.

Use a temporary HOME for socket tests. Enrollment and installation touch real workers.
