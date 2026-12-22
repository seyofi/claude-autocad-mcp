# Security policy

Claude CAD Bridge is a **beta**. It gives an AI model read access to a drawing open in AutoCAD, so its safety rests on what the code cannot do and on a few checks you can read.

## What the design guarantees, and how it is checked

* **Read only.** The plug-in has no handler that writes; unknown tool names are refused. Every read takes a read lock, opens objects for reading and aborts its transaction.
  A latch on `ObjectModified`, `ObjectAppended` and `ObjectErased` turns any change seen during a read into an error, discards the answer and switches the bridge off.
  Checked by the end-to-end tests against AutoCAD 2026 Core Console, including a deliberate modification during a read and a drawing file that is byte-identical afterwards.
* **Off by default.** Nothing listens until you type `CCB_ENABLE` and answer Yes (the default is No). `CCB_DISABLE`, 60 minutes without a request, or a detected modification switch it off and remove the key.
* **Only you can reach the pipe.** The named pipe is created with a current-user-only ACL. A client must authenticate with a fresh 32-byte key, and every message after the handshake carries its own HMAC tag ([protocol](docs/AUTOCAD_CONNECTOR_PROTOCOL.md)). The client checks that the pipe server is `acad.exe` with the recorded process id.
* **Drawing text is untrusted.** Strings read from a drawing are length-capped, stripped of control, bidirectional and zero-width characters, and marked `untrusted_content`.
* **No network listener, no write tools, no filesystem browsing and no DWG or DXF parsing in the server.** The capability flags are constants in the source, not configuration. In Claude Code, a project hook sends every drawing tool to a human for approval except the health check ([permission policy](docs/PERMISSION_POLICY.md)).
* **Audit trail.** `%LOCALAPPDATA%\ClaudeCADBridge\audit\*.jsonl`, hash-chained, without drawing content or keys.
* **Supply chain.** Python dependencies are hash-pinned and installed with `--require-hashes` ([details](docs/SUPPLY_CHAIN.md)).

## Known limits (please read)

* Another program running as the **same Windows user** is outside the boundary; the check on the client's command line is a heuristic, not a barrier.
* Everything a tool returns is sent to the AI model you are chatting with, so to your AI provider. Do not enable the bridge on a drawing you may not share.
* **Not independently audited.** The C# code has had no external review. The full AutoCAD window (`acad.exe`) has not been tested; the tests run in AutoCAD's Core Console.
* The protocol `CCB-IPC/3` is not frozen.
* Not for engineering or code-compliance decisions without checking by a qualified person.

The longer design documents ([connector security architecture](docs/AUTOCAD_CONNECTOR_SECURITY_ARCHITECTURE.md), [connector threat model](docs/AUTOCAD_CONNECTOR_THREAT_MODEL.md)) list the assumptions and the residual risks.
Documents marked "historical record" describe the first proof-of-concept phase and are kept for transparency.

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Use the repository's **Security** tab, then **Report a vulnerability** (private vulnerability reporting).
Include what you did, what you expected and what happened. Please give a reasonable time to fix before disclosing it. This is a one-person beta project; there is no bounty.

## For contributors

The automated tests fail if the read-only guarantees are weakened (a new write tool, a changed capability flag, a loosened approval gate, an import the server must not use).
Do not remove those tests to make a change pass; change the threat model in the same pull request and say why.
