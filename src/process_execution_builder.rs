use crate::core_data_structures::{
    PrimaryTargetExecutionPlan,
    STRING_SLICE_REPRESENTING_COMPILED_PACKAGE_VERSION,
};
use std::os::unix::process::CommandExt;
use std::path::Path;

use crate::core_data_structures::{MountSpecification, SandboxContext, TargetSpecification, ResolvedWineEngine, WineEngineAccessPolicy};
use crate::file_system_utilities::fs_absolute_path_secure;

// ==========================================
// 💡 命令行基础调度与帮助信息
// ==========================================

pub fn print_bwrap_winer_help_information() {
    println!(
        "🛠  bwrap-winer {} - Zero-Flags Transparent Wine Sandbox Proxy",
        STRING_SLICE_REPRESENTING_COMPILED_PACKAGE_VERSION,
    );
    println!("==========================================================================");
    println!("A lightweight, zero-flag Unix-style sandbox proxy utilizing bubblewrap.");
    println!();
    println!("USAGE:");
    println!("    bwrap-winer PROGRAM [ARGUMENTS...]");
    println!("    bwrap-winer wine PROGRAM [ARGUMENTS...]");
    println!("    bwrap-winer /path/to/wine PROGRAM [ARGUMENTS...]");
    println!("    WINER_ID=my_custom_sandbox_id bwrap-winer");
    println!("    bwrap-winer --list");
    println!("    bwrap-winer --version");
    println!("    bwrap-winer -h | --help");
    println!();
    println!("CONFIGURATION PYRAMID PRIORITY (Highest to Lowest):");
    println!("    [1] Environment Variables                          (Ephemeral instant override)");
    println!("    [2] Sandbox Runtime Meta (winer_meta.toml)         (Sandbox-local configuration overrides)");
    println!("    [3] User Sandbox Config (IDs/[WINER_ID].toml)      (Dotfiles-friendly profiles in XDG_CONFIG_HOME)");
    println!("    [4] Global User Config (config.toml)               (Global engineering configuration)");
    println!("    [5] Hardcoded default values                       (Built-in configuration defaults)");
    println!();
    println!("COMPLIANT PATHS (XDG BASE DIRECTORY SPECIFICATION):");
    println!("    Global Config  $XDG_CONFIG_HOME/bwrap-winer/config.toml             (Default: ~/.config/...)");
    println!("    User Profile   $XDG_CONFIG_HOME/bwrap-winer/IDs/[WINER_ID].toml");
    println!("    Sandbox Root   $XDG_DATA_HOME/bwrap-winer/sandboxes/                (Default: ~/.local/share/...)");
    println!("    Runtime Meta   $XDG_DATA_HOME/bwrap-winer/sandboxes/[WINER_ID]/winer_meta.toml");
    println!();
    println!("SUPPORTED CONFIGURATION KEYS & ENVIRONMENT VARIABLES:");
    println!("    WINER_EXE_PATH   Configured execution entry when no positional arguments are supplied.");
    println!("    WINER_EXE_ARGS   Arguments to pass to the target executable.");
    println!("    WINER_EXE_PRE    Configured launcher prefix command chain (e.g., '~/patch/patcher.exe').");
    println!("    WINER_WINE_PATH  Wine executable path or command name, default: 'wine'.");
    println!("    WINER_ID         Early sandbox identifier selection via environment or global configuration.");
    println!("    WINER_DATA_ROOT  Early sandbox storage root selection via environment or global configuration.");
    println!("    WINER_NET        Network access control: '1' (shared, default) or '0' (disconnected).");
    println!("    WINER_SHARE_PID  PID namespace sharing: '1' (shared, default) or '0' (isolated PID namespace).");
    println!("    WINER_IPC        IPC namespace sharing: '1' (shared, default) or '0' (isolated IPC namespace).");
    println!("    WINER_DEV        Input hardware pass-through: '1' (full /dev bind, default) or '0' (basic devices and GPU access).");
    println!("    WINER_DESKTOP    Virtual desktop resolution wrapper (e.g., '1920x1080', '1280x720', default: disabled).");
    println!("    WINER_PENETRATE  Automatic filesystem penetration: '0' (ephemeral file-only execution, default), '1' (parent), or 'n' (up to n parent levels).");
    println!("    WINER_GAMEMODE   GameMode high-performance wrapping: '1' (enable gamemoderun) or '0' (disabled, default).");
    println!("    WINER_BIND       Comma-separated read-write paths to mount (e.g., /host_dir:/sandbox_dir).");
    println!("    WINER_RO_BIND    Comma-separated read-only paths to mount (e.g., /host_dir:/sandbox_dir).");
    println!("    WINEPREFIX       Specific Host Wine prefix to automatically pass-through and heal.");
    println!();
    println!("BOOLEAN CONFIGURATION:");
    println!("    Native boolean settings accept only 0 (disabled) or 1 (enabled).");
    println!("    Missing settings use their built-in defaults.");
    println!("    Empty or otherwise invalid effective values terminate execution.");
    println!("    Third-party environment variables are not subject to this rule.");
}

/// 仅识别独立调用的版本查询，不扫描应用程序的执行参数。
fn is_standalone_version_query(
    slice_of_strings_representing_command_line_arguments: &[String],
) -> bool {
    slice_of_strings_representing_command_line_arguments.len() == 1
        && slice_of_strings_representing_command_line_arguments[0] == "--version"
}

/// 在宿主环境及沙箱初始化之前完成版本查询。
pub fn handle_version_command_if_needed(
    slice_of_strings_representing_command_line_arguments: &[String],
) {
    if is_standalone_version_query(
        slice_of_strings_representing_command_line_arguments,
    ) {
        println!(
            "bwrap-winer {}",
            STRING_SLICE_REPRESENTING_COMPILED_PACKAGE_VERSION,
        );
        std::process::exit(0);
    }
}

pub fn handle_help_command_if_needed(slice_of_strings_representing_command_line_arguments: &[String]) {
    if slice_of_strings_representing_command_line_arguments.is_empty()
        || slice_of_strings_representing_command_line_arguments[0] == "-h"
        || slice_of_strings_representing_command_line_arguments[0] == "--help"
    {
        if std::env::var("WINER_EXE_PATH").is_err() && std::env::var("WINER_ID").is_err() {
            print_bwrap_winer_help_information();
            std::process::exit(0);
        } else if !slice_of_strings_representing_command_line_arguments.is_empty() &&
                  (slice_of_strings_representing_command_line_arguments[0] == "-h" || slice_of_strings_representing_command_line_arguments[0] == "--help") {
            print_bwrap_winer_help_information();
            std::process::exit(0);
        }
    }
}

pub fn handle_list_command_if_needed(
    slice_of_strings_representing_command_line_arguments: &[String],
    path_slice_representing_sandbox_data_root_directory: &Path,
) {
    if !slice_of_strings_representing_command_line_arguments.is_empty() && slice_of_strings_representing_command_line_arguments[0] == "--list" {
        println!("📦 bwrap-winer - List of active sandboxes:");
        if path_slice_representing_sandbox_data_root_directory.exists() {
            if let Ok(read_dir_representing_sandbox_directories) = std::fs::read_dir(path_slice_representing_sandbox_data_root_directory) {
                let mut integer_representing_discovered_sandbox_directory_count = 0;
                for result_representing_sandbox_directory_entry in read_dir_representing_sandbox_directories {
                    if let Ok(directory_entry_representing_candidate_sandbox) = result_representing_sandbox_directory_entry {
                        if let Ok(file_type_representing_candidate_sandbox_directory_entry) = directory_entry_representing_candidate_sandbox.file_type() {
                            if file_type_representing_candidate_sandbox_directory_entry.is_dir() {
                                println!("  - {}", directory_entry_representing_candidate_sandbox.file_name().to_string_lossy());
                                integer_representing_discovered_sandbox_directory_count += 1;
                            }
                        }
                    }
                }
                if integer_representing_discovered_sandbox_directory_count == 0 {
                    println!("  (No sandboxes found)");
                }
            }
        } else {
            println!("  (Data root directory does not exist yet)");
        }
        std::process::exit(0);
    }
}

// ==========================================
// 🚀 终局管线：容器指令替换执行器
// ==========================================

pub fn assemble_bubblewrap_arguments_and_execute_process_replacement(
    sandbox_context_representing_runtime_environment: SandboxContext,
    target_specification_representing_validated_execution: TargetSpecification,
    primary_target_execution_plan_representing_resolved_sandbox_paths: PrimaryTargetExecutionPlan,
    vector_of_strings_representing_sorted_directories_to_create: Vec<String>,
    vector_of_verified_mount_specifications: Vec<MountSpecification>,
    resolved_wine_engine_representing_selected_execution_engine: ResolvedWineEngine,
) -> ! {
    let mut vector_of_strings_representing_bubblewrap_command_arguments: Vec<String> = Vec::new();
    let configuration_pyramid_representing_all_layers = &sandbox_context_representing_runtime_environment.configuration_pyramid_representing_all_layers;

    let path_buf_representing_canonicalized_physical_sandbox_home_directory = fs_absolute_path_secure(&sandbox_context_representing_runtime_environment.path_buf_representing_sandbox_home_directory);

    // ==========================================
    // 1. 系统核心挂载、挂载点创建及硬件节点
    // ==========================================

    let array_of_strings_representing_standard_readonly_bind_mount_paths = ["/usr", "/etc", "/sys", "/proc"];
    for string_slice_representing_path_to_bind in array_of_strings_representing_standard_readonly_bind_mount_paths {
        if Path::new(string_slice_representing_path_to_bind).exists() {
            vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("--ro-bind"));
            vector_of_strings_representing_bubblewrap_command_arguments.push(String::from(string_slice_representing_path_to_bind));
            vector_of_strings_representing_bubblewrap_command_arguments.push(String::from(string_slice_representing_path_to_bind));
        }
    }
    let array_of_strings_representing_conditional_readonly_bind_mount_paths = ["/bin", "/sbin", "/lib", "/lib64"];
    for string_slice_representing_path_to_bind in array_of_strings_representing_conditional_readonly_bind_mount_paths {
        if Path::new(string_slice_representing_path_to_bind).exists() {
            vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("--ro-bind-try"));
            vector_of_strings_representing_bubblewrap_command_arguments.push(String::from(string_slice_representing_path_to_bind));
            vector_of_strings_representing_bubblewrap_command_arguments.push(String::from(string_slice_representing_path_to_bind));
        }
    }

    vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("--tmpfs"));
    vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("/tmp"));
    vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("--tmpfs"));
    vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("/var"));
    vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("--tmpfs"));
    vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("/run"));

    if !sandbox_context_representing_runtime_environment.boolean_flag_indicating_network_enabled {
        vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("--unshare-net"));
    }
    if !sandbox_context_representing_runtime_environment.boolean_flag_indicating_pid_sharing_enabled {
        vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("--unshare-pid"));
    }
    if !sandbox_context_representing_runtime_environment.boolean_flag_indicating_ipc_sharing_enabled {
        eprintln!("[bwrap-winer] WARNING: IPC namespace unshared (WINER_IPC=0). Graphics acceleration or Vulkan may be unavailable.");
        vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("--unshare-ipc"));
    }

    if sandbox_context_representing_runtime_environment.boolean_flag_indicating_full_device_passthrough_enabled {
        if Path::new("/dev").exists() {
            vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("--dev-bind"));
            vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("/dev"));
            vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("/dev"));
        }
    } else {
        vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("--dev"));
        vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("/dev"));
    }

    for string_representing_directory_to_create in vector_of_strings_representing_sorted_directories_to_create {
        vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("--dir"));
        vector_of_strings_representing_bubblewrap_command_arguments.push(string_representing_directory_to_create);
    }

    // ==========================================
    // 2. 宿主机隐私家目录幻象映射与穿透验证层挂载
    // ==========================================

    let string_representing_host_home_directory_path = sandbox_context_representing_runtime_environment.path_buf_representing_host_home_directory.to_string_lossy().into_owned();
    let string_representing_sandbox_home_directory_path = sandbox_context_representing_runtime_environment.path_buf_representing_sandbox_home_directory.to_string_lossy().into_owned();
    vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("--bind"));
    vector_of_strings_representing_bubblewrap_command_arguments.push(string_representing_sandbox_home_directory_path);
    vector_of_strings_representing_bubblewrap_command_arguments.push(string_representing_host_home_directory_path.clone());
    
    vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("--setenv"));
    vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("HOME"));
    vector_of_strings_representing_bubblewrap_command_arguments.push(string_representing_host_home_directory_path.clone());
    vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("--setenv"));
    vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("USER"));
    vector_of_strings_representing_bubblewrap_command_arguments.push(sandbox_context_representing_runtime_environment.string_representing_host_username.clone());
    vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("--setenv"));
    vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("LOGNAME"));
    vector_of_strings_representing_bubblewrap_command_arguments.push(sandbox_context_representing_runtime_environment.string_representing_host_username);

    for mount_specification_representing_verified_mount in vector_of_verified_mount_specifications {
        let string_representing_host_source_path = mount_specification_representing_verified_mount.path_buf_representing_host_source.to_string_lossy().into_owned();
        let string_representing_container_destination_path = mount_specification_representing_verified_mount.path_buf_representing_container_destination.to_string_lossy().into_owned();
        if mount_specification_representing_verified_mount.boolean_flag_indicating_readonly {
            vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("--ro-bind"));
        } else {
            vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("--bind"));
        }
        vector_of_strings_representing_bubblewrap_command_arguments.push(string_representing_host_source_path);
        vector_of_strings_representing_bubblewrap_command_arguments.push(string_representing_container_destination_path);
    }

    // ==========================================
    // 3. 环境变量注入与引擎库嗅探
    // ==========================================

    // 💡 架构升级：通过暴露的方法直接获取全部 Keys，消除对内部 HashMap 的暴露
    let mut vector_of_all_configuration_keys = configuration_pyramid_representing_all_layers.get_all_configuration_keys();
    // 确保 WINEPREFIX 和 WINER_EXE_PATH 必定被计算和注入
    if !vector_of_all_configuration_keys.contains(&String::from("WINEPREFIX")) { vector_of_all_configuration_keys.push(String::from("WINEPREFIX")); }
    if !vector_of_all_configuration_keys.contains(&String::from("WINER_EXE_PATH")) { vector_of_all_configuration_keys.push(String::from("WINER_EXE_PATH")); }
    
    for string_representing_configuration_key in vector_of_all_configuration_keys {
        if !string_representing_configuration_key.starts_with("WINER_") || string_representing_configuration_key == "WINER_EXE_PATH" {
            // WINER_EXE_PATH 必须与实际传递给 Wine 的物理主目标路径一致。
            if string_representing_configuration_key == "WINER_EXE_PATH"
                && primary_target_execution_plan_representing_resolved_sandbox_paths
                    .option_representing_host_absolute_path_to_primary_target_executable
                    .is_some()
            {
                vector_of_strings_representing_bubblewrap_command_arguments.push(
                    String::from("--setenv"),
                );
                vector_of_strings_representing_bubblewrap_command_arguments.push(
                    String::from("WINER_EXE_PATH"),
                );
                vector_of_strings_representing_bubblewrap_command_arguments.push(
                    primary_target_execution_plan_representing_resolved_sandbox_paths
                        .string_representing_primary_target_argument_inside_sandbox
                        .clone(),
                );
                continue;
            }


            // WINEPREFIX 注入路径必须与挂载及一致性验证语义相同。
            if string_representing_configuration_key == "WINEPREFIX" {
                let string_representing_configured_wine_prefix =
                    configuration_pyramid_representing_all_layers.resolve_configuration_value("WINEPREFIX", "");

                let path_buf_representing_expected_host_wine_prefix_directory =
                    if string_representing_configured_wine_prefix.is_empty() {
                        path_buf_representing_canonicalized_physical_sandbox_home_directory
                            .join(".wine")
                    } else {
                        fs_absolute_path_secure(
                            Path::new(&string_representing_configured_wine_prefix),
                        )
                    };

                let path_buf_representing_wine_prefix_directory_inside_sandbox =
                    if let Ok(path_slice_representing_wine_prefix_subpath_within_physical_sandbox_home) =
                        path_buf_representing_expected_host_wine_prefix_directory.strip_prefix(
                            &path_buf_representing_canonicalized_physical_sandbox_home_directory,
                        )
                    {
                        sandbox_context_representing_runtime_environment
                            .path_buf_representing_host_home_directory
                            .join(path_slice_representing_wine_prefix_subpath_within_physical_sandbox_home)
                    } else {
                        path_buf_representing_expected_host_wine_prefix_directory
                    };

                vector_of_strings_representing_bubblewrap_command_arguments
                    .push(String::from("--setenv"));

                vector_of_strings_representing_bubblewrap_command_arguments
                    .push(String::from("WINEPREFIX"));

                vector_of_strings_representing_bubblewrap_command_arguments
                    .push(path_buf_representing_wine_prefix_directory_inside_sandbox.to_string_lossy().into_owned());

                continue;
            }

            let mut string_representing_resolved_value = configuration_pyramid_representing_all_layers.resolve_configuration_value(&string_representing_configuration_key, "");
            if !string_representing_resolved_value.is_empty() {
                // 如果 WINEPREFIX/EXE_PATH 落在沙箱内部，需进行容器内路径转换，保证其投射到假的 $HOME 中
                if string_representing_configuration_key == "WINEPREFIX" || string_representing_configuration_key == "WINER_EXE_PATH" {
                    let path_buf_representing_custom_path = fs_absolute_path_secure(Path::new(&string_representing_resolved_value));
                    
                    if path_buf_representing_custom_path.starts_with(&path_buf_representing_canonicalized_physical_sandbox_home_directory) {
                        if let Ok(path_slice_representing_relative_subpath) = path_buf_representing_custom_path.strip_prefix(&path_buf_representing_canonicalized_physical_sandbox_home_directory) {
                            let path_buf_representing_in_container_path = sandbox_context_representing_runtime_environment.path_buf_representing_host_home_directory.join(path_slice_representing_relative_subpath);
                            string_representing_resolved_value = path_buf_representing_in_container_path.to_string_lossy().into_owned();
                        }
                    }
                }
                vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("--setenv"));
                vector_of_strings_representing_bubblewrap_command_arguments.push(string_representing_configuration_key);
                vector_of_strings_representing_bubblewrap_command_arguments.push(string_representing_resolved_value);
            }
        }
    }

    vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("--unsetenv"));
    vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("LD_PRELOAD"));

    // 引擎环境配置与库路径嗅探
    let string_representing_canonicalized_wine_engine_executable_path =
        resolved_wine_engine_representing_selected_execution_engine.path_buf_representing_canonicalized_wine_engine_executable.to_string_lossy().into_owned();

    let boolean_flag_indicating_ld_library_path_injection_needed = configuration_pyramid_representing_all_layers.resolve_configuration_value("LD_LIBRARY_PATH", "").is_empty();
    let boolean_flag_indicating_gst_plugin_path_injection_needed = configuration_pyramid_representing_all_layers.resolve_configuration_value("GST_PLUGIN_PATH", "").is_empty();
    let mut string_representing_sniffed_gst_plugin_path = String::new();

    if let WineEngineAccessPolicy::RunnerDirectory(
        path_buf_reference_representing_authorized_wine_runner_root_directory
    ) = &resolved_wine_engine_representing_selected_execution_engine.wine_engine_access_policy_representing_automatic_filesystem_authorization
    {
        if boolean_flag_indicating_ld_library_path_injection_needed {
            let mut vector_of_strings_representing_inferred_library_paths = Vec::new();
            let array_of_strings_representing_potential_library_subdirectories = ["lib", "lib64", "files/lib", "files/lib64"];

            for string_slice_representing_library_subdirectory in array_of_strings_representing_potential_library_subdirectories {
                let path_buf_representing_potential_library_path = path_buf_reference_representing_authorized_wine_runner_root_directory.join(string_slice_representing_library_subdirectory);
                if std::fs::canonicalize(&path_buf_representing_potential_library_path)
                    .map(|path_buf_representing_canonicalized_candidate_directory| path_buf_representing_canonicalized_candidate_directory.is_dir()
                        && path_buf_representing_canonicalized_candidate_directory.starts_with(path_buf_reference_representing_authorized_wine_runner_root_directory))
                    .unwrap_or(false) {
                    vector_of_strings_representing_inferred_library_paths.push(path_buf_representing_potential_library_path.to_string_lossy().into_owned());
                }
            }

            if !vector_of_strings_representing_inferred_library_paths.is_empty() {
                let string_representing_joined_ld_library_path = vector_of_strings_representing_inferred_library_paths.join(":");
                vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("--setenv"));
                vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("LD_LIBRARY_PATH"));
                vector_of_strings_representing_bubblewrap_command_arguments.push(string_representing_joined_ld_library_path);
            }
        }

        if boolean_flag_indicating_gst_plugin_path_injection_needed {
            let mut vector_of_strings_representing_inferred_gst_paths = Vec::new();
            let array_of_strings_representing_potential_gst_subdirectories = [
                "lib/gstreamer-1.0", "lib64/gstreamer-1.0", "files/lib/gstreamer-1.0", "files/lib64/gstreamer-1.0"
            ];

            for string_slice_representing_gst_subdirectory in array_of_strings_representing_potential_gst_subdirectories {
                let path_buf_representing_potential_gst_path = path_buf_reference_representing_authorized_wine_runner_root_directory.join(string_slice_representing_gst_subdirectory);
                if std::fs::canonicalize(&path_buf_representing_potential_gst_path)
                    .map(|path_buf_representing_canonicalized_candidate_directory| path_buf_representing_canonicalized_candidate_directory.is_dir()
                        && path_buf_representing_canonicalized_candidate_directory.starts_with(path_buf_reference_representing_authorized_wine_runner_root_directory))
                    .unwrap_or(false) {
                    vector_of_strings_representing_inferred_gst_paths.push(path_buf_representing_potential_gst_path.to_string_lossy().into_owned());
                }
            }

            if !vector_of_strings_representing_inferred_gst_paths.is_empty() {
                string_representing_sniffed_gst_plugin_path = vector_of_strings_representing_inferred_gst_paths.join(":");
            }
        }
    }

    if boolean_flag_indicating_gst_plugin_path_injection_needed {
        vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("--setenv"));
        vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("GST_PLUGIN_PATH"));
        vector_of_strings_representing_bubblewrap_command_arguments.push(string_representing_sniffed_gst_plugin_path);
    }

    vector_of_strings_representing_bubblewrap_command_arguments.push(String::from("--die-with-parent"));

    // ==========================================
    // 4. v0.3.0 意图级目标分发与指令完美缝合组装
    // ==========================================

    // 消费已经统一结算的沙箱内部工作目录。
    vector_of_strings_representing_bubblewrap_command_arguments.push(
        String::from("--chdir"),
    );
    vector_of_strings_representing_bubblewrap_command_arguments.push(
        primary_target_execution_plan_representing_resolved_sandbox_paths
            .path_buf_representing_working_directory_inside_sandbox
            .to_string_lossy()
            .into_owned(),
    );

    // 第二层分发：沙箱内部实际执行参数流 (Inner Command Stream)
    let mut vector_of_strings_representing_sandbox_inner_command_execution: Vec<String> = Vec::new();
    
    // a. 宿主外围包装器注入 (如 gamemoderun)
    if sandbox_context_representing_runtime_environment.boolean_flag_indicating_gamemode_enabled {
        vector_of_strings_representing_sandbox_inner_command_execution.push(String::from("gamemoderun"));
    }
    
    // b. 无论目标为何，物理形态必然接管给 Wine 代理（先推入 wine 二进制）
    vector_of_strings_representing_sandbox_inner_command_execution.push(string_representing_canonicalized_wine_engine_executable_path);
    
    // c. 预推导前缀指令流完美回填 (Launcher Prefix Backfill)
    for string_representing_launcher_prefix_command in target_specification_representing_validated_execution.vector_of_strings_representing_launcher_prefix_commands {
        vector_of_strings_representing_sandbox_inner_command_execution.push(string_representing_launcher_prefix_command);
    }
    
    // d. 消费已经统一结算的沙箱内部主目标参数。
    vector_of_strings_representing_sandbox_inner_command_execution.push(
        primary_target_execution_plan_representing_resolved_sandbox_paths
            .string_representing_primary_target_argument_inside_sandbox,
    );

    // e. 原样透传目标参数 (Target Arguments Passthrough)
    // 💡 架构设计说明：
    // 阶段 3 的 remaining_cli_arguments 在【模式 A (CLI直通)】下已包含所有 CLI 传入的参数；
    // 在【模式 B (纯配置)】下已提前装载了配置中的 WINER_EXE_ARGS 。
    // 此处直接透传 remaining_cli_arguments，既履行了模式 A 下忽略配置的承诺，又保证了模式 B 的参数完整。
    for string_representing_remaining_execution_argument in target_specification_representing_validated_execution.vector_of_strings_representing_remaining_cli_arguments {
        vector_of_strings_representing_sandbox_inner_command_execution.push(string_representing_remaining_execution_argument);
    }
    
    // 缝合所有内部指令至 bwrap 参数尾部
    for string_representing_inner_argument in vector_of_strings_representing_sandbox_inner_command_execution {
        vector_of_strings_representing_bubblewrap_command_arguments.push(string_representing_inner_argument);
    }

    // ==========================================
    // 5. 调用系统 Execve 接管进程
    // ==========================================

    let mut command_representing_final_process_replacement_invocation = std::process::Command::new("bwrap");
    command_representing_final_process_replacement_invocation.args(&vector_of_strings_representing_bubblewrap_command_arguments);
    let io_error_representing_failed_process_replacement = command_representing_final_process_replacement_invocation.exec();

    eprintln!("[bwrap-winer] CRITICAL ERROR: Failed to execute process replacement system call (execve): {:?}", io_error_representing_failed_process_replacement);
    std::process::exit(1);
}


#[cfg(test)]
mod version_query_tests {
    use super::is_standalone_version_query;

    #[test]
    fn recognizes_standalone_version_query() {
        assert!(is_standalone_version_query(&[
            String::from("--version"),
        ]));
    }

    #[test]
    fn does_not_recognize_empty_arguments_as_version_query() {
        assert!(!is_standalone_version_query(&[]));
    }

    #[test]
    fn preserves_application_version_argument() {
        assert!(!is_standalone_version_query(&[
            String::from("game.exe"),
            String::from("--version"),
        ]));
    }

    #[test]
    fn preserves_application_version_argument_with_explicit_engine() {
        assert!(!is_standalone_version_query(&[
            String::from("wine"),
            String::from("game.exe"),
            String::from("--version"),
        ]));
    }

    #[test]
    fn does_not_recognize_version_with_additional_arguments() {
        assert!(!is_standalone_version_query(&[
            String::from("--version"),
            String::from("additional-argument"),
        ]));
    }

    #[test]
    fn does_not_reserve_short_version_alias() {
        assert!(!is_standalone_version_query(&[
            String::from("-v"),
        ]));
    }
}
