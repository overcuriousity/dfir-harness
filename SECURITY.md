# Security

Report vulnerabilities privately through GitHub: **Security → Report a vulnerability** on this repository
(<https://github.com/overcuriousity/dfir-harness/security/advisories/new>). Do not file them as public issues.

Supported: the latest release.

What counts here:
- a tool call that escapes the sandbox: reads or writes a path it should not see, writes a `--ro` input, or
  reaches the network from an analysis call;
- a way to alter, remove or reorder entries of a sealed session log, or its blobs, that `verify` or `verify.py`
  does not report;
- a network connection that the policy should have asked about or refused, or one that is not logged;
- an API key or credential written to the log, the terminal or a diagnostic.

Known limits, by design:
- Below the full level Landlock cannot hide a subtree of the working directory. When the configuration
  directory, `allow.toml` or the sessions root lie inside it (for example, working directory `$HOME`), a
  `degraded` call can read and change them. The harness warns at start; choose a working directory outside them.
- At the `degraded` level Landlock limits a network call's TCP to the proxy's port, not its address. Each call
  records this in its `missing` field.
- A question about a program waits until it is answered or the run is aborted; it has no timeout.

What does not: content in the evidence steering the model (prompt injection is out of scope by design; report a
way it gets past the sandbox instead), a kernel exploit from inside the sandbox, and anything that needs
`--sandbox off`.
