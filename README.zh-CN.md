<p align="center">
  <img src="assets/uacalm.svg" width="96" height="96" alt="UACalm 盾牌图标">
</p>
<h1 align="center">UACalm</h1>
<p align="center"><strong>按需提权，自选身份，保留 UAC。</strong></p>
<p align="center">一款轻量级、基于策略的 Windows 应用提权管理工具。</p>
<p align="center">
  <a href="README.md">English</a> · 简体中文 · <a href="#快速开始">快速开始</a> · <a href="SETUP.md">维护手册</a> · <a href="LICENSE">AGPL-3.0-only</a>
</p>

管理员可以决定**哪些应用能提权**、**谁可以启动**，以及**应用以谁的身份运行**。授权用户之后从桌面快捷方式启动应用，无需反复确认 UAC 提示。打开管理端仍需管理员权限。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/overview-dark.png">
  <img src="assets/overview-light.png" alt="UACalm 管理端主页，展示示例启动记录、运行身份选项与维护入口">
</picture>

*界面中的账户与启动记录均为示例。*

## 如何配置策略

每条**启动记录**把一个受保护的目录、一组可提权用户和一种运行身份关联起来。例如，硬件监控工具可以用本人身份运行，设备维护工具可以交给独立的管理员账户运行。

| 当前选项 | 运行身份 | 使用说明 |
| --- | --- | --- |
| 自动提权 | 名单内已登录的用户本人 | 管理员使用现有完整令牌，标准用户使用一次性 S4U 令牌。此模式不保存密码。S4U 令牌不携带访问网络共享或进行远程认证所需的用户凭据。 |
| 专用管理员账户 | 新建或已有的本地管理员 | 每条记录有一条单独的凭据任务，凭据由 Windows 任务计划程序保管。 |

同一安装目录下的记录共用一条 SYSTEM 任务。管理端检查权限、账户身份和启动目标。即使管理端已关闭，启动器也会在收到请求时重新校验。

> [!WARNING]
> **授权覆盖记录目录及其子目录下所有符合条件的启动目标。** 如果应用面向不同用户，请分开建记录。提权应用可以用自身权限执行其他代码。请避免授权命令行、脚本解释器，以及允许用户自行加载插件或执行命令的应用。UACalm 不提供应用沙箱。

## 快速开始

1. 在 Windows x64 上[从源码构建](#构建与测试)。只需将 `target\release\UACalm.exe` 复制到独立目录，例如 `C:\Program Files\UACalm`。确认只有受信任的管理员和 SYSTEM 能修改该目录，保持 UAC 开启。
2. 打开 `UACalm.exe`，完成管理员授权。点击**新建记录**，选择运行身份，填写记录名称并指定可提权的本机用户。
3. 在**启动目标**页点击**打开启动目标文件夹**，放入可信的 `.exe` 文件或 Windows 快捷方式 `.lnk`。快捷方式可以指向记录目录外已安装的应用，实际 EXE 和工作目录都需通过权限校验。
4. 点击**全部校验**，解决提示的问题，再为授权用户**创建桌面快捷方式**。之后从该快捷方式启动应用即可。

以 **Windows 磁盘清理**为例，如果你经常需要清理系统文件，可以新建一条名为「系统工具」的记录。将指向 `cleanmgr.exe` 的快捷方式放到 `records\系统工具\磁盘清理.lnk`，无需复制系统文件。以后从 UACalm 生成的桌面快捷方式启动即可。

管理端会在安装目录内释放运行组件并维护相关文件，也会收紧目录内部分文件的权限。请勿把其他资料放在这里。

## 撤销授权与卸载

- 调整记录的可提权用户并保存，即可更新授权。仅删除桌面快捷方式仍会保留授权。
- **删除记录前，请先备份记录目录中的全部文件。** 卸载时，在管理端逐条删除记录，核对专用账户的处理选项，再回到主页删除全局 SYSTEM 任务。退出后清理剩余快捷方式和安装文件。重新打开管理端可能会自动补建全局任务。
- 请妥善保护 `records.json`、清单备份和 `runtime\keys\`。反馈问题前请先对日志和截图脱敏。权限、故障恢复与排查方法见[使用与维护手册](SETUP.md)。

## 构建与测试

准备稳定版 Rust 的 `x86_64-pc-windows-msvc` 工具链、Visual Studio C++ 生成工具及 Windows SDK。在仓库根目录打开 PowerShell，先构建运行时，再构建管理端。构建脚本会将运行端的 Release 文件和 Windows 图标嵌入管理端。

```powershell
cargo build --locked --release --bins -p uacalm-runtime
cargo build --locked --release -p uacalm
```

运行时构建完成后，可运行主工作区测试和两套独立回归测试。两套测试各自保留锁文件，三个工作区通过[仓库的 Cargo 配置](.cargo/config.toml)共用根目录的 `target\`。

```powershell
cargo test --locked --workspace
cargo test --locked --manifest-path manager/tests/isolated/Cargo.toml --lib
cargo test --locked --manifest-path manager/tests/windows/Cargo.toml --lib
```

在仓库根目录运行 `cargo clean --profile dev`，可清理调试和测试产物并保留 Release 版程序。

## 设计灵感与许可

UACalm 的设计灵感来自 [Microsoft Intune Endpoint Privilege Management（EPM）](https://learn.microsoft.com/zh-cn/intune/epm/overview)。项目使用 Rust 独立开发，提权策略在 Windows 本机配置和执行，无需接入 Intune。

UACalm 采用 [GNU Affero 通用公共许可证第 3 版](LICENSE)（仅限第 3 版，`AGPL-3.0-only`），不提供担保。第三方库和字体保留各自的许可证。

分发二进制文件时，请附上许可证和[第三方声明](THIRD-PARTY-NOTICES.txt)，并按第 6 条提供对应源码。如果你修改了 UACalm，且有用户通过网络与修改版远程交互，第 13 条要求向这些用户显著提供免费获取该版本对应源码的途径。
