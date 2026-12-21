# agy-switch

面向无头 Linux / Unix 与 Cursor Remote 环境的零网络 Antigravity 账号管理 CLI。核心切换逻辑移植自 [cc-switch](https://github.com/farion1231/cc-switch) 的 `agy_account` 模块，将系统 Keyring 存储适配为本地单文件/双槽位凭据存储。

## 适用平台

- **Linux / macOS（Unix）**：面向无头环境与 Cursor Remote，零桌面依赖（无需 GTK / WebKitGTK / D-Bus / Keyring 系统包），凭据文件与备份默认使用 Unix `0600` 权限。

## 设计原则

- **零网络请求**：不包含 HTTP / OAuth / 额度查询代码，不持有第三方 OAuth 凭据，不调用 Google OAuth 或内部接口。
- **第一方登录与自动续期**：添加账号通过官方 Antigravity 扩展或原生 `agy` 完成；切换后即使 `access_token` 已过期，由官方客户端启动/重载时自行使用 `refresh_token` 续期。
- **原样保存与回写**：启用 `serde_json` `preserve_order`，完整保留第一方写入的原始 JSON 结构与字段（如 `id_token_email`、`writer_id`、`unified`、`token.expires_in`、`token.expiry`、`auth_method`）。
- **防丢号与原子写入**：切号及开始加号前先回收已收录账号的最新 `access_token`，未收录、已删除或格式无法识别的线上登录按账号分桶暂存至 `agy-login-stash.json`（不自动复活进账号库，暂存文件损坏时中止切号）；支持 Unified Google Session 双槽位路由、幂等切号与 `switch_incomplete` 半完成保护；覆盖前默认生成 `0600` 备份；采用临时文件 + `fsync` + `rename` + 回读校验，拒绝符号链接与目录；删除账号仅删除本地副本，不修改线上凭据文件。

## 安装、构建与测试

### 1. 下载预编译二进制（推荐）

从 [GitHub Releases](https://github.com/jaychenthinkfast/agy-switch/releases) 按平台下载对应压缩包（Linux 包均为静态链接 `musl` 二进制，不依赖系统 `glibc` 版本，通用兼容各发行版与容器）：

| 平台 | 产物文件 |
| :--- | :--- |
| Linux `x86_64`（Intel / AMD 64 位） | `agy-switch-<tag>-linux-x86_64.tar.gz` |
| Linux `arm64`（ARM 64 位） | `agy-switch-<tag>-linux-arm64.tar.gz` |
| macOS `arm64`（Apple Silicon） | `agy-switch-<tag>-macos-arm64.tar.gz` |

解压并安装到 `$PATH` 示例（以 Linux `x86_64` 为例）：

```sh
tar -xzf agy-switch-v0.1.2-linux-x86_64.tar.gz
mkdir -p ~/.local/bin
install -m 755 agy-switch-v0.1.2-linux-x86_64/agy-switch ~/.local/bin/agy-switch
```

### 2. 从源码构建

仅依赖标准 Rust 工具链：

```sh
# 克隆仓库并构建
git clone https://github.com/jaychenthinkfast/agy-switch.git
cd agy-switch
cargo test
cargo build --release
```

构建产物：`./target/release/agy-switch`

安装到 `$PATH`（任选一种）：

```sh
# 方式 1：软链接到 ~/.local/bin（后续 cargo build --release 自动生效）
mkdir -p ~/.local/bin
ln -sfn "$(pwd)/target/release/agy-switch" ~/.local/bin/agy-switch

# 方式 2：使用 cargo install 安装到 ~/.cargo/bin
cargo install --path .
```

或直接从 GitHub 安装：

```sh
cargo install --git https://github.com/jaychenthinkfast/agy-switch
```

## 路径与环境变量

所有路径均按「命令行参数 > 环境变量 > 默认值」解析，无硬编码绝对路径：

| 配置项 | 命令行参数 | 环境变量 | 默认值 |
| :--- | :--- | :--- | :--- |
| 线上凭据文件 | `--target-file <PATH>` | `AGY_ACCOUNT_TARGET_FILE` | `$HOME/.gemini/jetski-standalone-oauth-token` |
| Scope 缓存目录 | `--scope-dir <DIR>` | `AGY_ACCOUNT_SCOPE_DIR` | Linux: `$XDG_CONFIG_HOME/{antigravity,Antigravity}`（默认 `$HOME/.config/...`）；macOS 额外包含 `$HOME/Library/Application Support/{antigravity,Antigravity}` |
| 本地账号库目录 | — | `AGY_ACCOUNT_DATA_DIR` | `$HOME/.agy_account_cli` |

> **两种官方客户端凭据路径说明**：
> - Cursor 扩展拉起的 `agy --hub --app_data_dir=antigravity` 使用默认路径 `~/.gemini/jetski-standalone-oauth-token`；当 `~/.gemini/jetski-standalone-oauth-token-unified-session` 存在（Unified Google Session）时，自动按双槽位协议路由至 `~/.gemini/jetski-standalone-oauth-token-unified`，并支持新旧槽位双向切换。
> - 终端直接运行的独立 `agy` CLI 使用 `~/.gemini/antigravity-cli/antigravity-oauth-token`（操作时通过 `--target-file` 或 `AGY_ACCOUNT_TARGET_FILE` 指定），同样支持双槽位协议（`antigravity-oauth-token-unified` + `antigravity-oauth-token-unified-session`）；其他自定义文件名保持单文件模式。

## 命令参考

```sh
# 收录当前线上凭据文件（或指定备份文件）
agy-switch capture [--file PATH] [--label TEXT] [--email EMAIL] [--json]

# 两阶段添加新账号（适配 Cursor Reload Window）
agy-switch add-start [--target-file PATH] [--scope-dir DIR] [--json]
agy-switch add-finish [--label TEXT] [--email EMAIL] [--target-file PATH] [--json]
agy-switch add-cancel [--target-file PATH] [--json]

# 单命令轮询添加（适用于独立外部 SSH 终端，超时自动回滚）
agy-switch add-watch [--timeout SECS] [--label TEXT] [--email EMAIL] [--target-file PATH] [--scope-dir DIR] [--json]

# 查看已保存账号与当前线上状态（输出不包含任何 token 明文）
agy-switch list [--target-file PATH] [--json]
agy-switch current [--target-file PATH] [--scope-dir DIR] [--json]

# 零网络切号（支持按 ID / 邮箱 / label 匹配）
agy-switch switch <ID|EMAIL|LABEL> [--target-file PATH] [--scope-dir DIR] [--no-backup] [--json]

# 设置、覆盖或清空已保存账号的 label（不区分大小写防重名，不修改线上凭据文件）
agy-switch label <ID|EMAIL|LABEL> <NEW_LABEL> [--target-file PATH] [--json]
agy-switch label <ID|EMAIL|LABEL> --clear [--target-file PATH] [--json]

# 仅移除本地库副本（不修改线上凭据文件）
agy-switch remove <ID|EMAIL|LABEL> [--json]
```

## 常用工作流

### 1. 收录已有第一方账号

```sh
agy-switch capture --label main
```

### 2. 添加新账号（Cursor Remote 两阶段流程）

```sh
# 1. 回收当前账号、保存回滚快照，并清空线上凭据与 credential-user-scope
agy-switch add-start
```

2. 在 Cursor 中执行 `Developer: Reload Window`，确认 Antigravity 扩展进入未登录状态。
3. 通过官方扩展界面点击登录，在浏览器中完成新 Google 账号授权。

```sh
# 4. 原样收录新账号
agy-switch add-finish --label second
agy-switch list
```

若中途放弃，执行 `agy-switch add-cancel` 可立即恢复原账号凭据。

### 3. 切换账号

```sh
agy-switch switch main
```

执行后**立即**在 Cursor 中执行 `Developer: Reload Window`（或开启新的独立 `agy` 会话）以加载新凭据。

### 4. `refresh_token` 失效恢复

若某账号因长期未使用、撤销授权或风控导致 `refresh_token` 失效，在官方扩展/`agy` 中重新登录后执行一次 `agy-switch capture` 即可按邮箱原位覆盖更新本地副本。

## 本地存储结构

默认位于 `~/.agy_account_cli/`（全部凭据相关文件权限为 `0600`）：

- `agy_accounts.json`：已收录账号库与原始凭据 JSON 副本（`dismissed` 记录已删除副本 ID，`switch_incomplete` 记录切号半完成保护标记）。
- `pending_login.json`：`add-start` 期间暂存的回滚快照，完成或取消后自动删除。
- `agy-login-stash.json`：多条目登录暂存，按账号 ID（或 `unrecognized`）分桶保存未收录、已删除或无法识别的线上凭据，避免切号/加号丢失登录。

## 注意事项与免责声明

- **切号后必须立即重载窗口**：若旧的 `agy --hub` 进程未退出，其内存中仍持有旧账号，下次定时续期时会将旧账号覆盖写回 `~/.gemini/jetski-standalone-oauth-token`。
- **备份回滚**：`switch` 默认在覆盖目标文件前于同目录生成 `*.bak.<YYYYMMDD_HHMMSS_fff>`（`0600` 权限），可直接复制覆盖还原。
- **不涉及外部进程控制**：本工具不启动、关闭或注入任何 `agy` / Cursor 进程。
- **使用边界**：本工具仅提供纯本地凭据文件的手动切换能力，不包含任何网络请求、自动切号、多账号轮换或配额绕过机制。请仅用于管理本人合法持有的账号，并遵守 Google 及 Antigravity 的相关服务条款。

## 致谢与许可

- 核心 Antigravity 账号识别与切换协议移植自 [farion1231/cc-switch](https://github.com/farion1231/cc-switch)（MIT License）。
- 本项目基于 [MIT License](./LICENSE) 开源。
