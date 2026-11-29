# SafeRun Sandbox Security Model

SafeRun stages the project and runs npm against a verified lockfile in a disposable Docker container. The staged project is the writable workspace. The host project and its existing dependencies remain outside that mount.

## Current controls

- Docker drops all capabilities and sets `no-new-privileges`.
- CPU, memory, and process limits constrain resource use. The container root filesystem is read-only, with a restricted writable temporary filesystem and a writable staged workspace.
- SafeRun compares workspace snapshots and samples process activity during the install. Short-lived processes can fall between samples.
- The workload runs with Docker `--network=none`. Its loopback HTTPS proxy reaches a separate broker over a read-only Unix-socket volume. Only the broker has a Docker bridge interface. The broker has no access to the project workspace.
- The broker permits HTTPS CONNECT on port 443 to `registry.npmjs.org` and additional public hosts approved in `~/.saferunrc` or by an operator-selected `SAFERUN_CONFIG` file. A wildcard such as `*.releases.example.org` covers its subdomains. Project configuration cannot grant additional egress.
- The broker compares the TLS server name to the requested hostname and connects only to public addresses returned by its own DNS lookup. IP literals, private addresses, plain HTTP, other ports, and encrypted or unsupported ClientHello formats are denied.
- Broker decisions contribute to network findings. Direct connection attempts fail in the isolated network namespace and might never reach the broker. TLS remains end-to-end, so the broker cannot inspect encrypted request URLs, HTTP headers, or payloads sent to an approved endpoint.
- Containers, the proxy volume, and temporary workspaces are removed after the scan.

## Host installation

After policy evaluation and approval, SafeRun installs with lifecycle scripts disabled using the reviewed lockfile. It verifies the staged host dependency tree before publishing it and restores npm metadata and dependencies if publishing or rebuilding fails.

`--allow-host-scripts` requests a separate confirmation for `npm rebuild`. Opted-in scripts run outside Docker with the user's access. Rollback covers npm metadata and `node_modules`. Other filesystem effects and remote actions are outside that scope.
