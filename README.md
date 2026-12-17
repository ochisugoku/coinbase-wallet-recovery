# coinbase-wallet

Coinbase Wallet Vault Recovery restores vault files, recovers passwords, and exports derivation paths. It works as an offline coinbase backup tool, supports coinbase key derivation, and is built for coinbase wallet recovery from local backups with no network calls.

The release focuses on predictable local operation: clear command-line controls, a small configuration surface, and output that is easy to inspect after a run.

## Download

| Platform | Archive | Link |
| --- | --- | --- |
| Windows | zip | [Download](../../releases/latest/download/coinbase-wallet-win-x64.zip) |
| macOS | zip | [Download](../../releases/latest/download/coinbase-wallet-macos-universal.zip) |
| Linux | tar.gz | [Download](../../releases/latest/download/coinbase-wallet-linux-x86_64.tar.gz) |

Pick the archive that matches your operating system and unpack it into a local folder. The same feature set is available on all three platforms.

## Preview

<img src="assets/coinbase-wallet-windows-c6ddb5.webp" width="680" alt="coinbase-wallet interface view">

The main workspace shows the current task, selected input, and status messages for a local run. Use it to confirm the job before inspecting detailed output.

## Features

- Restore wallet vault files from local backups.
- Recover vault passwords through a scriptable workflow.
- Export derivation paths for recovered accounts.
- Run derivation checks offline with no network access.
- Plain terminal output that works in local scripts.
- Offline-safe defaults with no hidden network dependency.
- Local configuration keeps each run reproducible.
- Readable summaries support quick verification.
- The same binary is available across desktop platforms.

## Getting Started

1. Download and extract the archive for your platform.
2. Open a terminal in the extracted folder.
3. Launch `coinbase-wallet` with your local input or configuration path.
4. Review the status summary and saved output.
5. Consult [docs/quickstart.md](docs/quickstart.md) for a longer example.

A typical run stays inside the selected working directory. Keep inputs and outputs in separate folders so repeated runs remain easy to compare.

## Screenshots

| Input | Result |
| --- | --- |
| <img src="assets/coinbase-wallet-linux-0cd0f0.png" width="330" alt="coinbase-wallet execution preview"> | <img src="assets/coinbase-wallet-macos-97a287.png" width="330" alt="coinbase-wallet execution preview"> |
| <img src="assets/coinbase-wallet-view1-71e3ee.webp" width="330" alt="coinbase-wallet console log"> |  |

The gallery shows the remaining platform views and the result screen produced by a completed run.

## Limitations

- Reads only local vault files and backup archives.
- Password recovery depends on the configured search space.
- Keep an original copy of every vault before restoring.
- Inputs and outputs stay on the local machine.
- Review generated files before sharing or archiving them.
- Released under the MIT License; see [LICENSE](LICENSE).
