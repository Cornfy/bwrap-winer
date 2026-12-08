# bwrap-winer

`bwrap-winer` is a lightweight, zero-flag Unix-style sandbox proxy designed to run Windows applications via Wine inside application-isolated **Bubblewrap (`bwrap`)** environments.

We adhere strictly to the UNIX philosophy: *"Do one thing and do it well."*

---

## Key Features

- **Zero-Flags Architecture**: Configuration is separated from execution arguments. Argument order and boundaries are preserved, with filesystem path projection applied to discovered physical resources.
- **Dynamic Configuration Pyramid**: Resolves configurations hierarchically:
  `Environment Variables -> Local Sandbox Meta (TOML) -> User Config (TOML) -> Global Config (TOML) -> Defaults`.
- **Custom Engine Auto-Mounting**: Specify a Wine executable path or command name via `WINER_WINE_PATH`. Recognized independent runners are mounted read-only with automatic library path discovery. Unrecognized layouts receive an executable-only mount, with additional dependencies configurable through `WINER_RO_BIND`.
- **Shared Path Exclusion**: Restricts automatic directory penetration into protected host paths to reduce unintended filesystem exposure.
- **Ephemeral Execution by Default**: External primary executables are mounted individually as read-only files into a writable temporary runtime directory.
- **Persistent Application State**: Each sandbox maintains its own persistent virtual HOME and default Wine prefix independently of temporary execution files.
- **Mount Consistency Validation**: Validates required execution resources against the final planned mount layout before launching Wine.
- **Process Lifecycle Binding**: Uses Bubblewrap `--die-with-parent` to couple the sandbox lifecycle to its parent process.
- **Target Validation**: Rejects native Linux ELF binaries when supplied as physical application targets, while preserving Wine engine and multicall execution.

---

## Directory Structure Specification (XDG Compliant)

```text
~/.config/bwrap-winer/
├── config.toml              # General configuration
└── IDs
    └── [WINER_ID].toml      # User configuration

~/.local/share/bwrap-winer/sandboxes/[WINER_ID]/
├── winer_meta.toml          # Local configuration overrides for this sandbox
└── sandbox_home/            # Isolated virtual HOME directory
    └── .wine/               # Sandboxed Wine Prefix
```

---

## Configuration Variables & Environment Keys

Configuration files use a custom flat, TOML-like key-value format rather
than a complete TOML parser.

`WINER_*` variables and `WINEPREFIX` can override configuration through the
host environment. Other configured keys are injected into the sandbox
environment and may override inherited environment values.

`WINER_DATA_ROOT` and `WINER_ID` are resolved during early sandbox selection,
before sandbox-specific configuration layers are loaded. Set these selection
parameters through the host environment or global configuration.

| Variable Name | Default | Description |
|---|---|---|
| `WINER_EXE_PATH` | Empty | Target executable file path (can substitute CLI argument). |
| `WINER_EXE_ARGS` | Empty | Arguments to pass to the target executable. |
| `WINER_EXE_PRE` | Empty | Custom launcher prefix command chain (e.g., `~/patch/patcher.exe`). |
| `WINER_WINE_PATH` | `wine` | Wine executable path or command name resolved through the host PATH. |
| `WINER_ID` | Auto-Hash | Explicit override for the unique sandbox identifier. |
| `WINER_DATA_ROOT` | XDG default | Alternative root directory path for sandboxes storage. |
| `WINER_NET` | `1` | Network access control: '1' (shared, default) or '0' (disconnected). |
| `WINER_SHARE_PID` | `1` | PID namespace sharing: '1' (shared, default) or '0' (isolated PID namespace). |
| `WINER_IPC` | `1` | IPC namespace sharing: '1' (shared, default) or '0' (isolated IPC namespace). |
| `WINER_DEV` | `1` | Input hardware pass-through: '1' (full /dev bind, default) or '0' (basic devices and GPU access). |
| `WINER_DESKTOP` | Empty | Virtual desktop resolution wrapper (e.g., '1920x1080', '1280x720', default: disabled). |
| `WINER_PENETRATE` | `0` | Automatic filesystem penetration depth: '0' (file-only, ephemeral execution for external primary targets), '1' (parent), or 'n' (up to n parent levels, subject to safety restrictions). Invalid values fall back to '0'. |
| `WINER_GAMEMODE` | `0` | GameMode high-performance wrapping: '1' (enable gamemoderun) or '0' (disabled, default). |
| `WINER_BIND` | Empty | Comma-separated read-write paths to mount (e.g., `/host_dir:/sandbox_dir`). |
| `WINER_RO_BIND` | Empty | Comma-separated read-only paths to mount (e.g., `/host_dir:/sandbox_dir`). |
| `WINEPREFIX` | Empty | Specific Host Wine prefix to automatically pass-through and heal. |

**Strict boolean configuration:** Native boolean settings (`WINER_NET`,
`WINER_SHARE_PID`, `WINER_IPC`, `WINER_DEV`, and `WINER_GAMEMODE`) accept
only `0` (disabled) or `1` (enabled). Missing settings use their built-in
defaults. Empty strings and all other effective values, including
`true` and `false`, cause execution to terminate with a configuration error.
Only the effective value after configuration precedence is applied is
validated. Third-party environment variables are not subject to this rule.

---

## CLI Execution Contract

```text
bwrap-winer [WINE_ENGINE] PROGRAM [ARGUMENTS...]
```

Both invocation forms are supported:

```bash
bwrap-winer game.exe
bwrap-winer /path/to/wine game.exe
```

The optional Wine engine declaration is recognized by the entry name
`wine` or `wine64`. When omitted, the engine is selected through the
configuration hierarchy.

After the optional engine declaration is consumed, the first remaining
argument is the execution entry. Subsequent arguments retain their
original order and argument boundaries.

For example:

```bash
bwrap-winer patcher.exe game.exe
bwrap-winer cmd /c echo Hello
```

In the first example, `patcher.exe` is the execution entry and
`game.exe` is an argument. bwrap-winer does not attempt to infer which
application is the actual business-level main program.

Physical resource discovery assists filesystem mounting but never
promotes a subsequent argument to the execution entry.

Positional CLI arguments bypass profile target settings
(`WINER_EXE_PRE`, `WINER_EXE_PATH`, and `WINER_EXE_ARGS`).
When no positional arguments are supplied, these configuration fields
define the execution chain explicitly.

---

## Filesystem Isolation and Execution Model

### Default Ephemeral Execution

When the effective value of `WINER_PENETRATE` is `0`, an external physical
primary executable is mounted as a read-only file under:

    /tmp/bwrap-winer/runtime/

The runtime directory becomes the application's working directory and is
writable. The executable itself is not copied or made writable.

This provides the following behavior:

- The executable's original host directory is not automatically exposed.
- Neighboring files are not automatically mounted.
- Files created in the temporary runtime directory are not persistent.
- The virtual HOME and default Wine prefix remain persistent.
- Automatic sandbox identity continues to use the original target identity,
  rather than the temporary execution path.

Programs already located inside the persistent sandbox HOME retain their
persistent filesystem projection instead of being relocated.

Virtual Wine commands and Wine multicall tools do not require physical
primary executable relocation.

Temporary runtime files disappear when the sandbox's temporary filesystem
is destroyed.

### Applications Requiring Their Original Directory

Some applications require adjacent DLLs, configuration files, game assets,
or writable installation directories. Self-updating applications may also
require write access to their own executable.

For applications that require access to their original directory, explicitly
authorize directory penetration:

    WINER_PENETRATE=1 bwrap-winer /path/to/game/game.exe

A positive penetration depth allows automatic read-write mounting of up to
the specified number of parent directory levels, subject to protected-path
restrictions.

Alternatively, use explicit read-only or read-write mounts to expose only
the required resources, or install the application inside its persistent
sandbox HOME.

Existing configurations with an explicit positive penetration depth retain
their configured behavior. Existing configuration files are not automatically
rewritten when defaults change.

### Secondary Resource Arguments

The first execution entry remains the primary target. Subsequent arguments
are never promoted to primary targets.

Explicit Unix-style paths in launcher prefix arguments and remaining
execution arguments may be recognized as existing physical resource files.

For example:

    bwrap-winer installer.exe /path/to/package.msi
    bwrap-winer patcher.exe ./resources/game.exe

Bare filenames in secondary arguments are not automatically resolved through
PATH or the current directory. Windows-style paths and ordinary non-resource
arguments remain application arguments.

Discovered resources are subject to the effective penetration policy:

- Zero penetration grants automatic read-only file access.
- Positive penetration may grant read-write directory access.
- Resources inside the persistent sandbox HOME use its existing mapping.

Discovered resource arguments may be rewritten to their effective sandbox
paths. Argument ordering, argument boundaries, and repeated occurrences
are preserved.

If a discovered resource cannot be consistently mapped to its original host
source under the final planned mount layout, execution is rejected rather
than silently passing an incorrect resource path to Wine.

### Explicit Mount Authorization

Use WINER_BIND for read-write access and WINER_RO_BIND for read-only access.

Both support comma-separated entries:

    /host/path
    /host/path:/container/path

Container destinations are normalized without resolving them through host
filesystem symlinks. Parent-directory traversal components are rejected.

Explicit mounts targeting the same destination must agree on their host
source and access mode. Conflicting authorizations are rejected.

Nested explicit mounts are ordered so that ancestor mounts precede their
descendant mounts. A read-only parent with an explicitly authorized writable
child is therefore supported.

Explicit mounts can take precedence over overlapping optional host runtime
integration mounts.

The ephemeral runtime directory is reserved while ephemeral primary
execution is active. Other mounts cannot replace or overlap that reserved
execution area.

Required execution resources, including the primary executable, Wine engine,
recognized runner directory, and Wine prefix, are checked against the final
planned mount layout. Inconsistent mappings are rejected before execution.

These checks validate the planned filesystem mapping. They are not a
complete simulation of kernel path resolution or a guarantee against
concurrent host filesystem changes.

### Temporary Storage and Resource Limits

The ephemeral runtime uses the sandbox's temporary filesystem.

Its capacity is finite and depends on the host and kernel environment.
Large temporary writes may fail, and severe memory pressure may terminate
processes.

Before ephemeral execution, bwrap-winer checks Linux MemAvailable and
emits a warning when available host memory is below 512 MiB.

This is a non-blocking diagnostic, not a measurement of the sandbox's
available tmpfs capacity. It does not automatically resize temporary
storage, migrate files to disk, or prevent execution.

### Security Boundary

bwrap-winer is designed for host-native application isolation, persistent
state separation, and controlled filesystem exposure.

It intentionally reuses host runtime capabilities instead of providing a
complete independent operating system environment.

The default configuration shares network, PID and IPC namespaces and
provides broad device access. Display, audio, session services, host system
directories, and explicitly authorized resources may also be accessible.

Read-only mounts restrict writes through those mappings, but do not prevent
reading exposed information.

Wine runner recognition is a structural heuristic. Filesystem planning
checks do not constitute a complete security audit.

Do not treat the default configuration as a hardened environment for
executing arbitrary malicious software.

---

## Quick Start

### 1. Basic Usage
Run an installer or application transparently:
```bash
bwrap-winer WeChatSetup.exe
```

### 2. Run with a Custom Wine Engine
`bwrap-winer` recognizes independent Wine runner layouts and mounts their roots read-only:
```bash
bwrap-winer /home/user/runners/wine-version/bin/wine WeChatSetup.exe
```

Wine executables located inside Proton-style directory layouts can also be
recognized. This does not imply support for the Proton launcher or its full
runtime environment.

For unrecognized runner layouts, only the executable is automatically mounted.
Use `WINER_RO_BIND` to expose additional dependencies when necessary.

Runner recognition is a structural heuristic, not a security certification.
Only use runners and explicitly shared directories that you trust.

### 3. Explicit Sandbox Configuration
Combine explicit sandbox selection, Wine engine selection, and filesystem permissions:
```bash
WINER_ID=test \
      WINER_WINE_PATH="/home/user/runners/wine-version/bin/wine" \
      WINER_BIND="/home/user/Games" \
      WINER_RO_BIND="/home/user/Downloads" \
      WINER_EXE_PATH="" \
      WINER_EXE_ARGS="" \
      WINEPREFIX="/home/user/prefixes/test_prefix" \
      bwrap-winer cmd
```

### 4. List active sandboxes
```bash
bwrap-winer --list
```

### 5. Query the backend version

```bash
bwrap-winer --version
```

Prints the compiled package version in a single line without initializing
the sandbox, resolving a Wine engine, or invoking Bubblewrap.

The version is derived from `Cargo.toml` at compile time.
The standalone `--version` invocation is a management query;
version arguments supplied after an application entry remain application
arguments.

---

## 🛠️ Build Guide

This project has no third-party Rust crate dependencies. It can be built
natively or cross-compiled into statically linked distribution binaries.

Execution still requires Bubblewrap, a compatible Wine engine, and the
necessary host runtime facilities.

### Prerequisites
* **Rust Toolchain**: Install via `rustup` (standard stable channel is recommended).
* **Bubblewrap**: Ensure `bwrap` is installed on your host system (e.g., `sudo pacman -S bubblewrap` on Arch Linux or `sudo apt install bubblewrap` on Debian/Ubuntu).

---

### Makefile Reference

A GNU `Makefile` is provided to automate compilation, environment setup, and cross-compilation targets.

| Command | Description |
| :--- | :--- |
| `make setup` | Checks and automatically installs the target toolchains (`x86_64` and `aarch64` musl) via rustup. |
| `make build` | Compiles the native release binary and places it under `./bin/bwrap-winer`. |
| `make run` | Compiles and immediately executes the local binary with the `--help` flag. |
| `make release` | Cross-compiles statically-linked musl binaries for both AMD64 and ARM64 into `./builds/`. |
| `make clean` | Cleans up Makefile-managed Cargo build artifacts, `./bin/`, and `./builds/` build directories. |
| `make help` | Displays the help menu with all available targets. |

---

### Step-by-Step Compilation

#### 1. Local Development & Native Build
To build the native binary for your current CPU architecture and test it locally:
```bash
# Build the binary
make build

# Run the proxy help menu
./bin/bwrap-winer --help
```

#### 2. Multi-Architecture Static Distribution
To prepare release-ready, static binaries for distribution:
```bash
make release
```
This will compile and generate two statically linked, stripped binaries inside the `./builds/` directory:
* `builds/bwrap-winer_linux_amd64` (AMD64 Static)
* `builds/bwrap-winer_linux_arm64` (ARM64 Static)

#### 🔍 Behind the Magic (Self-Contained Linker)
The `make release` command leverages Rust's built-in LLD linker (`rust-lld`) combined with the compiler flag `-C link-self-contained=yes`. 

This enables **seamless cross-compilation** without requiring you to install multi-arch dynamic headers, libraries, or external GNU compilers (like `aarch64-linux-gnu-gcc`) on your host machine.

---

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
