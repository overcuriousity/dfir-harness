# Airgapped install

Every release installs and runs on a machine with no network access.

## What to carry across

Download these from the release page on a connected machine:

| File | Purpose |
|---|---|
| `dfir-harness-<version>-x86_64-unknown-linux-musl-offline.tar.gz` (or `aarch64`) | static binary, `install.sh`, example config, licences, `SHA256SUMS` |
| `install.sh` | the installer, also inside each bundle |
| `SHA256SUMS` | checksums of the release files |
| `dfir-harness-<version>-src-vendored.tar.gz` | optional: the source with every dependency, to build without network |

Check them before you carry them across:

```sh
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify dfir-harness-<version>-x86_64-unknown-linux-musl-offline.tar.gz --repo overcuriousity/dfir-harness
```

The attestation shows that the file was built by this repository's release workflow from the tagged commit. It needs
network, so check it on the connected machine; on the airgapped side `sha256sum -c` is enough.

## Install

The installer never uses the network and never calls `sudo`. It checks every file against the bundle's
`SHA256SUMS` and refuses a bundle for another architecture before it copies anything.

```sh
sh install.sh --archive dfir-harness-<version>-x86_64-unknown-linux-musl-offline.tar.gz
```

This installs `~/.local/bin/dfir-harness` and puts this file, the licences and `config.example.toml` in
`~/.local/share/dfir-harness/`. `--prefix DIR` installs under `DIR` instead; system-wide is
`--prefix /usr/local`, run as root. An existing `config.toml` or `allow.toml` is never touched. If
`~/.local/bin` is not on `PATH`, the installer prints the line to add to your shell profile.

## Build from source without network

```sh
tar -xzf dfir-harness-<version>-src-vendored.tar.gz
cd dfir-harness-<version>
cargo build --release --offline --frozen --bin dfir-harness
```

The archive's `.cargo/config.toml` points Cargo at the bundled `vendor/` directory. It needs the Rust toolchain named
in `rust-toolchain.toml` (installed beforehand, for example from a `rustup` offline installer) and a C compiler for
`ring`. The binary is `target/release/dfir-harness`; `--version` ends in `source` instead of a commit.

## A local model

The model client connects only to `models.<name>.base_url`. It ignores `HTTP_PROXY` and similar variables; set
`models.<name>.proxy` if a proxy is needed.

- On the same machine: plain `http` to loopback, as in the example config.
- Elsewhere on the network: `https`. A certificate from a private CA works once that CA is in the system trust store
  (on Debian and Ubuntu: copy it to `/usr/local/share/ca-certificates/` and run `update-ca-certificates`).

```toml
default_model = "lab"

[models.lab]
api = "openai"
base_url = "https://llm.lab.internal/v1"
name = "qwen3-coder"
context_window = 65536
```

If the server wants a key, put it in a file readable only by you and name it in `api_key_file`.

## Sandbox prerequisites

The level is chosen at start and printed: `full`, `degraded` or `off`.

- `full` needs unprivileged user namespaces. Ubuntu 24.04 restricts them through AppArmor; allow them with
  `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` (persist it in `/etc/sysctl.d/`), or keep the
  restriction and accept `degraded`.
- `degraded` (no user namespaces): Landlock and seccomp carry the filesystem and network rules; the session log and
  configuration cannot be hidden from tool calls, and the harness warns about that. Landlock limits TCP to the proxy
  port only on kernel 6.7 or newer.
- Memory, process and CPU limits come from cgroup v2 when a delegated subtree exists; otherwise from rlimits. To get
  one: `systemd-run --user --scope -p Delegate=yes dfir-harness --ro ./evidence`.

## Signing without network

Seals are signed with `gpg` 2.1 or newer. Create a key on the machine, or import one:

```sh
gpg --quick-generate-key "Examiner Name <examiner@lab.invalid>" ed25519 sign 2y
gpg --list-secret-keys --with-colons | awk -F: '/^fpr/ { print $10; exit }'
```

Put the fingerprint in `config.toml`, and a folder on a separate medium as the second copy of every seal:

```toml
[log]
gpg_key = "0123456789ABCDEF0123456789ABCDEF01234567"
seal_dir = "/media/seals"
```

A key on a hardware token works the same way once `gpg --card-status` shows it. The passphrase or PIN is asked by
gpg-agent's pinentry. In the terminal interface without a graphical display, a pinentry would draw over the
interface, so gpg may not start one there: sign anything once before you start, so that gpg-agent has the passphrase
or PIN cached:

```sh
echo test | gpg --local-user <fingerprint> --clearsign > /dev/null
```

Without a usable key, seals are written unsigned and `dfir-harness seal <id> --sign-unsigned` signs them later.

## Handing over a session

```sh
dfir-harness export <id> --out /media/usb/inv-42-session
```

On the receiving machine, which needs only Python 3 and `gpg`:

```sh
python3 -I /media/usb/inv-42-session/verify.py /media/usb/inv-42-session
```

The reader checks signatures with their own keyring, so they import the examiner's public key and mark it trusted
first; `--bundled-keys` uses the keys inside the export instead, which cannot vouch for themselves. Either way the
reader must compare the signer's fingerprint that `verify.py` prints with one they got from the examiner by another
route. `python3 -I verify.py --version` prints the script's SHA-256, to compare with a copy they trust.

## What uses the network

The harness makes no connection of its own: no update check, no telemetry. Two parts connect:

- the model client, to the configured `base_url` (and `proxy`, if set);
- the proxy, for tool calls that ask for network, and only as `network.mode` and the approvals allow. Every
  connection is logged. With `network.mode = "off"` or `--network off`, network tool calls are refused.
