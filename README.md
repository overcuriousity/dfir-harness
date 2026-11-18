# dfir-harness

An agent harness for forensic examiners: a language model reads, searches and runs programs in a working directory,
and every tool call runs in a kernel-enforced sandbox. The session record is a signed, tamper-evident log that a
third party can check without this tool.

It is not:
- a place to run malware samples: namespaces are no boundary against a kernel exploit; use a throwaway VM;
- a defence against prompt injection: content in the evidence can steer the model; the sandbox limits what it can
  reach;
- a way to reproduce model output: what can be replayed are the recorded tool outputs.

Linux only, x86_64 and aarch64.

## Install

From a release bundle, without network (details in [AIRGAP.md](AIRGAP.md)):

```sh
sha256sum -c SHA256SUMS --ignore-missing
sh install.sh --archive dfir-harness-<version>-x86_64-unknown-linux-musl-offline.tar.gz
```

This installs `~/.local/bin/dfir-harness` and, in `~/.local/share/dfir-harness/`, the example configuration and the
licences. `--prefix DIR` installs elsewhere; as root, `--prefix /usr/local` installs system-wide.

From source, with the toolchain of `rust-toolchain.toml`:

```sh
cargo build --release --locked --bin dfir-harness
```

## First run

Point it at an OpenAI-compatible or Anthropic endpoint in `~/.config/dfir-harness/config.toml`. The harness reads
nothing from the working directory; every key, with its default, is in `config.example.toml`.

```toml
default_model = "local"

[models.local]
api = "openai"
base_url = "http://127.0.0.1:8080/v1"
name = "qwen3-coder"
context_window = 65536
```

### Claude subscription OAuth

Run `claude setup-token`, save the printed token as `~/.config/dfir-harness/claude-oauth-token` with user-only permissions, and configure:

```toml
default_model = "claude"

[models.claude]
api = "anthropic"
base_url = "https://api.anthropic.com/v1"
name = "claude-sonnet-4-5"
context_window = 200000
max_tokens = 8192
images = true
# api_key_file = "~/.config/dfir-harness/claude-oauth-token"
```

Uncomment `api_key_file` after creating the token file. API keys and Anthropic-compatible gateways keep their existing behavior. Anthropic may classify third-party OAuth traffic as paid extra usage rather than the subscription's included allowance; dfir-harness does not emulate Claude Code's private billing header or refresh the token.

Then start it in a working directory, with the evidence read-only:

```sh
cd ~/cases/inv-42
dfir-harness --ro ./evidence
```

## What the sandbox does

Each tool call runs in its own worker process. At the full level (unprivileged user namespaces allowed) it sees:

| Path | Analysis call | Network call |
|---|---|---|
| Working directory | read-write, nothing executes from it | the same |
| `--ro` paths and stored outputs | read-only | absent |
| Tools directory (`~/.local/share/dfir-harness/tools`) | read-only, executable | read-write, executable |
| System paths (`/usr`, `/etc`, …) | read-only, credential files masked | read-only |
| Home, configuration, session logs | absent | absent |

- A call has either the evidence or the network, never both. Network calls reach only a proxy inside the harness,
  which asks before any private address (and, with `--network ask`, before any address).
- seccomp, Landlock, no capabilities, `no_new_privs`, memory and process limits, and a timeout that kills the whole
  process tree.
- Without user namespaces the level is `degraded`: Landlock and seccomp carry the rules. `--sandbox off` runs calls
  as plain processes. The level is shown at start and in the status line, and recorded for every call.
- What it does not stop: a model putting what it has read into a URL of a network call (logged, not prevented), a
  downloaded tool producing wrong results or damaging the working directory, a kernel exploit.

## Approvals

`read`, and `write` and `edit` inside the working directory, run unasked; so do read-only utilities such as `ls`,
`grep`, `strings` and `sha256sum`. Every other program asks: allow once, in this directory, always, or deny with a
note for the model. "In this directory" and "always" are written to `~/.config/dfir-harness/allow.toml`, which you can
edit by hand.

The rule is the program, not its arguments, and a listed program can start others (`find -exec`, an interpreter, a
shell if you list one). The sandbox is the boundary; the list steers.

`--profile triage` allows only `read` and the built-in programs, asks nothing, and has no network.

## The session record

Each session is a folder under `~/.local/share/dfir-harness/sessions/`: an append-only `log.jsonl` with a Merkle
tree over its entries, the full tool outputs as blobs, and seals (GPG-signed tree heads). Set `log.gpg_key` to sign
seals; without a key they stay unsigned until `seal --sign-unsigned`. `log.seal_dir` copies every seal to a second
place.

```sh
dfir-harness sessions
dfir-harness seal <id>
dfir-harness verify <id>
dfir-harness export <id> --out /media/usb/inv-42-session
```

An export holds the session, the signers' public keys, a signed `MANIFEST.sha256` and `verify.py`, which checks it
with Python 3 and `gpg` alone:

```sh
python3 -I verify.py /media/usb/inv-42-session
```

A seal shows that the log has not changed since it was signed, nothing about before.

## Modes

```sh
dfir-harness                        # the terminal interface
dfir-harness -c                     # continue the latest session of this directory
dfir-harness -r                     # choose a session to resume
dfir-harness -p "List the files"    # print mode: one prompt, the answer on stdout
dfir-harness --mode json "Summarise ./notes.txt"
dfir-harness --mode rpc             # JSON commands on stdin, events on stdout
```

In the interface Enter sends (or steers a running agent), Alt+Enter queues a follow-up and Esc aborts. Commands:
`/model`, `/compact`, `/seal`, `/tree`, `/resume`, `/new`, `/quit`.

## Requirements

A Linux kernel; unprivileged user namespaces for the full sandbox level; `gpg` 2.1 or newer for signing. The harness
makes no network connection of its own: the model client connects to the configured endpoint, and the proxy only for
network tool calls.

Licence: BSD-3-Clause ([LICENSE](LICENSE)). Third-party licences: [THIRD-PARTY-LICENSES](THIRD-PARTY-LICENSES).
