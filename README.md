<p align="center">
  <img src="assets/uacalm.svg" width="96" height="96" alt="UACalm shield">
</p>
<h1 align="center">UACalm</h1>
<p align="center"><strong>Elevate approved apps. Choose the identity. Keep UAC enabled.</strong></p>
<p align="center">A lightweight, policy-based privilege elevation manager for Windows.</p>
<p align="center">
  English · <a href="README.zh-CN.md">简体中文</a> · <a href="#quick-start">Quick start</a> · <a href="LICENSE">AGPL-3.0-only</a>
</p>

An administrator decides **which apps** can run elevated, **who** may launch them, and **whose identity** each app uses. Approved users can then launch those apps from a desktop shortcut without repeated User Account Control (UAC) prompts. Opening the manager still requires administrator privileges.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/overview-dark.png">
  <img src="assets/overview-light.png" alt="UACalm showing sample launch records, identity settings and maintenance controls">
</picture>

*The manager currently uses Simplified Chinese. The preview shows sample records.*

## How a policy works

Each **launch record** links a protected folder to a list of local users and a run identity. For example, a hardware monitor might run as the signed-in user, while a maintenance utility runs under a separate administrator account.

| Current option | Runs as | What to know |
| --- | --- | --- |
| Automatic elevation (自动提权) | The authorized signed-in user | Uses an administrator’s existing full token or a temporary S4U token for a standard user. No password is stored. The S4U token lacks credentials for network shares and remote authentication. |
| Designated administrator (专用管理员账户) | A new or existing local administrator | Windows Task Scheduler stores the credentials for a separate task associated with this record. |

Records in one installation share a SYSTEM task. UACalm checks permissions, account identities and launch targets. The launcher repeats its checks when a user requests a launch, even if the manager is closed.

> [!WARNING]
> **Approval covers every eligible target in the record’s folder and its subfolders.** Use separate records for different audiences. An elevated app can run other code with its privileges. Avoid shells, script runners and apps that load user-writable plug-ins or commands. UACalm does not sandbox applications.

## Quick start

1. [Build from source](#build-and-test) on Windows x64. Copy only `target\release\UACalm.exe` to a dedicated folder such as `C:\Program Files\UACalm`. Verify that only trusted administrators and SYSTEM can modify it. Keep UAC enabled.
2. Open `UACalm.exe` and approve the administrator prompt. Select **新建记录** (New record), choose the run identity, name the record and select the local users allowed to launch its apps.
3. Under **启动目标** (Launch targets), choose **打开启动目标文件夹**. Add a trusted `.exe` or a Windows `.lnk` shortcut. A shortcut can point to an installed app outside the record folder. Its executable and working directory must pass the permission checks.
4. Select **全部校验** (Validate all), resolve any warnings, then choose **创建桌面快捷方式** for an authorized user. Launch the app from that shortcut.

The manager extracts the runtime components and maintains files under its installation directory. Keep unrelated files out of that directory. UACalm may tighten permissions on files placed there.

## Maintenance and removal

- To revoke access, update the record’s authorized users and save. Removing a desktop shortcut alone leaves the authorization in place.
- **Back up the files in each record folder before deleting it.** Delete the records in the manager, review any dedicated accounts, then remove the shared SYSTEM task from the home page. Close the manager and remove the remaining shortcuts and installation files. Reopening the manager can recreate the task.
- Keep `records.json`, its backups and `runtime\keys\` private. Redact logs and screenshots before reporting a problem. The [maintenance guide (Chinese)](SETUP.md) covers recovery, permissions and diagnostics.

## Build and test

Use stable Rust with the `x86_64-pc-windows-msvc` toolchain, Visual Studio C++ Build Tools and the Windows SDK. Run these commands in PowerShell at the repository root. Build the runtime first because the manager embeds its release binaries along with the Windows icon.

```powershell
cargo build --locked --release --bins -p uacalm-runtime
cargo build --locked --release -p uacalm
```

Run the workspace and the two independent regression suites after building the runtime.

```powershell
cargo test --locked --workspace
cargo test --locked --manifest-path manager/tests/isolated/Cargo.toml --lib
cargo test --locked --manifest-path manager/tests/windows/Cargo.toml --lib
```

## Inspiration and license

UACalm’s approach to policy-based elevation was inspired by [Microsoft Intune Endpoint Privilege Management (EPM)](https://learn.microsoft.com/en-us/intune/epm/overview). UACalm is an independent Rust project that runs locally on Windows without requiring Intune.

UACalm is licensed under the [GNU Affero General Public License v3.0 only](LICENSE) (`AGPL-3.0-only`). It comes without warranty. Third-party libraries and fonts retain their respective licenses.

If you distribute binaries, include the license and [third-party notices](THIRD-PARTY-NOTICES.txt) and make the corresponding source available under section 6. If you modify UACalm and users interact with that version remotely over a network, section 13 requires a prominent offer of free access to its corresponding source for those users.
