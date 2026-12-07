use crate::core_data_structures::{
    DiscoveredSecondaryResource,
    SecondaryResourceArgumentOrigin,
};

use std::path::{Path, PathBuf};

use crate::core_data_structures::{TargetCategory, TargetSpecification, SandboxContext, ResolvedWineEngine, WineEngineAccessPolicy};
use crate::file_system_utilities::{
    fs_absolute_path_secure,
    check_if_file_is_linux_native_elf,
    calculate_fnv1a_64_bit_hash_of_string,
    generate_slug_from_absolute_filesystem_path,
    resolve_wine_runner_root_directory_from_binary_path,
};

// ==========================================
// 🚀 阶段 1：基础 CLI 解析与 ID 推导
// ==========================================

/// 从 CLI 提取原始参数，剥离可能的自定义 Wine 引擎声明
pub fn parse_target_executable_and_remaining_arguments_from_cli(
    slice_of_strings_representing_command_line_arguments: &[String]
) -> (Option<String>, Vec<String>) {
    let mut option_representing_cli_custom_wine_path: Option<String> = None;
    let mut vector_of_strings_representing_raw_target_and_arguments: Vec<String> = Vec::new();

    if !slice_of_strings_representing_command_line_arguments.is_empty() {
        let string_representing_first_argument = &slice_of_strings_representing_command_line_arguments[0];
        let string_representing_first_argument_lowercase = string_representing_first_argument.to_lowercase();
        
        if (string_representing_first_argument_lowercase == "wine"
            || string_representing_first_argument_lowercase == "wine64"
            || string_representing_first_argument_lowercase.ends_with("/wine")
            || string_representing_first_argument_lowercase.ends_with("/wine64"))
            && slice_of_strings_representing_command_line_arguments.len() > 1
        {
            option_representing_cli_custom_wine_path = Some(string_representing_first_argument.clone());
            vector_of_strings_representing_raw_target_and_arguments = slice_of_strings_representing_command_line_arguments.iter().skip(1).cloned().collect();
        } else {
            vector_of_strings_representing_raw_target_and_arguments = slice_of_strings_representing_command_line_arguments.to_vec();
        }
    }
    
    (option_representing_cli_custom_wine_path, vector_of_strings_representing_raw_target_and_arguments)
}

/// 解析绝对唯一的沙箱身份标识 (WINER_ID)
pub fn resolve_sandbox_identity(
    slice_of_strings_representing_raw_target_and_arguments: &[String],
    path_slice_representing_global_config_root: &Path,
) -> String {
    if let Ok(string_representing_explicit_sandbox_id) = std::env::var("WINER_ID") {
        return string_representing_explicit_sandbox_id;
    } 
    
    // 快速读取全局配置中的 WINER_ID 或 WINEPREFIX
    let path_buf_representing_global_configuration_file_path = path_slice_representing_global_config_root.join("config.toml");
    let hash_map_representing_global_configuration_keys_and_values = crate::configuration_management::parse_simple_flat_toml_file_into_hash_map(&path_buf_representing_global_configuration_file_path);
    
    if let Some(string_representing_global_sandbox_id) = hash_map_representing_global_configuration_keys_and_values.get("WINER_ID") {
        return string_representing_global_sandbox_id.clone();
    }
    
    // 使用 ConfigurationPyramid 临时实例查询 WINEPREFIX，自动支持环境变量覆盖
    let configuration_pyramid_representing_early_stage_configuration_layers = crate::core_data_structures::ConfigurationPyramid::new(
        hash_map_representing_global_configuration_keys_and_values,
        std::collections::HashMap::new(),
        std::collections::HashMap::new(),
    );

    let string_representing_wine_prefix_resolved_value = configuration_pyramid_representing_early_stage_configuration_layers.resolve_configuration_value("WINEPREFIX", "");
    
    if !string_representing_wine_prefix_resolved_value.is_empty() {
        let path_buf_representing_explicit_wine_prefix = fs_absolute_path_secure(Path::new(&string_representing_wine_prefix_resolved_value));
        let string_representing_prefix_slug = generate_slug_from_absolute_filesystem_path(&path_buf_representing_explicit_wine_prefix);
        let string_representing_prefix_hash = calculate_fnv1a_64_bit_hash_of_string(&path_buf_representing_explicit_wine_prefix.to_string_lossy());
        return format!("{}-{}", string_representing_prefix_slug, string_representing_prefix_hash);
    }
    
    if !slice_of_strings_representing_raw_target_and_arguments.is_empty() {
        // [极简探测容错] 因为 ID 推导比较早期，为了保证省略 .exe 的参数也能推导一致，做一个最轻量的尝试
        let string_reference_representing_first_target_argument = &slice_of_strings_representing_raw_target_and_arguments[0];
        let path_buf_representing_resolved_first_target_argument = fs_absolute_path_secure(Path::new(string_reference_representing_first_target_argument));
        
        let path_buf_representing_final_id_target = if !path_buf_representing_resolved_first_target_argument.exists() && !string_reference_representing_first_target_argument.to_lowercase().ends_with(".exe") {
            let path_buf_representing_exe_fallback = fs_absolute_path_secure(Path::new(&format!("{}.exe", string_reference_representing_first_target_argument)));
            if path_buf_representing_exe_fallback.exists() { path_buf_representing_exe_fallback } else { path_buf_representing_resolved_first_target_argument }
        } else {
            path_buf_representing_resolved_first_target_argument
        };

        let string_representing_executable_slug = generate_slug_from_absolute_filesystem_path(&path_buf_representing_final_id_target);
        let string_representing_executable_hash = calculate_fnv1a_64_bit_hash_of_string(&path_buf_representing_final_id_target.to_string_lossy());
        return format!("{}-{}", string_representing_executable_slug, string_representing_executable_hash);
    }

    eprintln!("[bwrap-winer] CRITICAL ERROR: Target executable or WINER_ID not specified.");
    std::process::exit(1);
}

// ==========================================
// 🔬 阶段 2：纯粹宿主物理实体探针
// ==========================================

/// 对目标字符串执行多重物理探测，支持自动附加 ".exe" 以适配 Windows 使用习惯。
/// 架构优化：优先在传入的“激活引擎目录”中搜索，从而建立一个专属于当前 Runner 的轻量级虚拟 PATH。
fn probe_host_physical_entity(
    string_slice_representing_raw_argument: &str,
    option_representing_active_wine_engine_binary_directory: Option<&Path>,
) -> Option<PathBuf> {
    let vector_of_strings_representing_candidate_physical_entity_names = if string_slice_representing_raw_argument.to_lowercase().ends_with(".exe")
        || string_slice_representing_raw_argument.to_lowercase().ends_with(".bat") 
        || string_slice_representing_raw_argument.to_lowercase().ends_with(".msi") 
    {
        vec![string_slice_representing_raw_argument.to_string()]
    } else {
        // .exe 容错探测扩展
        vec![string_slice_representing_raw_argument.to_string(), format!("{}.exe", string_slice_representing_raw_argument)]
    };

    for string_representing_candidate_name in vector_of_strings_representing_candidate_physical_entity_names {
        // 1. 显式路径探测（带正反斜杠）
        if string_representing_candidate_name.contains('/') || string_representing_candidate_name.contains('\\') || string_representing_candidate_name.starts_with("~") {
            let path_buf_representing_candidate_physical_entity = fs_absolute_path_secure(Path::new(&string_representing_candidate_name));
            if path_buf_representing_candidate_physical_entity.exists() && path_buf_representing_candidate_physical_entity.is_file() {
                return Some(path_buf_representing_candidate_physical_entity);
            }
        } else {
            // 2. 优先搜寻当前激活引擎的 bin 目录
            if let Some(path_slice_representing_active_wine_engine_binary_directory) = option_representing_active_wine_engine_binary_directory {
                let path_buf_representing_candidate_physical_entity = path_slice_representing_active_wine_engine_binary_directory.join(&string_representing_candidate_name);
                if path_buf_representing_candidate_physical_entity.exists() && path_buf_representing_candidate_physical_entity.is_file() {
                    return Some(fs_absolute_path_secure(&path_buf_representing_candidate_physical_entity));
                }
            }

            // 3. 宿主 Linux PATH 物理搜寻
            if let Ok(string_representing_host_path_environment_variable) = std::env::var("PATH") {
                for string_slice_representing_directory in string_representing_host_path_environment_variable.split(':') {
                    let path_buf_representing_candidate_physical_entity = Path::new(string_slice_representing_directory).join(&string_representing_candidate_name);
                    if path_buf_representing_candidate_physical_entity.exists() && path_buf_representing_candidate_physical_entity.is_file() {
                        return Some(fs_absolute_path_secure(&path_buf_representing_candidate_physical_entity));
                    }
                }
            }

            // 4. 当前工作目录 (CWD) 保底物理探测
            if let Ok(path_buf_representing_host_current_working_directory) = std::env::current_dir() {
                let path_buf_representing_candidate_physical_entity = path_buf_representing_host_current_working_directory.join(&string_representing_candidate_name);
                if path_buf_representing_candidate_physical_entity.exists() && path_buf_representing_candidate_physical_entity.is_file() {
                    return Some(fs_absolute_path_secure(&path_buf_representing_candidate_physical_entity));
                }
            }
        }
    }
    None
}

/// 次级资源探针：仅识别显式 Unix 文件路径。
/// 不搜索 PATH，不搜索 Runner 目录，不补全扩展名。
/// 裸文件名及 Windows 路径始终交由 Wine 自行解释。
fn resolve_secondary_resource_path(
    string_slice_representing_original_resource_argument: &str,
    path_slice_representing_host_current_directory: &Path,
    option_representing_host_home_directory: Option<&Path>,
) -> Option<PathBuf> {
    if !string_slice_representing_original_resource_argument.contains("/")
        || string_slice_representing_original_resource_argument.contains(char::from(92))
        || string_slice_representing_original_resource_argument.contains(":")
        || string_slice_representing_original_resource_argument.starts_with("-")
    {
        return None;
    }

    let path_slice_representing_raw_resource_path = Path::new(string_slice_representing_original_resource_argument);

    let path_buf_representing_candidate_host_resource_path = if string_slice_representing_original_resource_argument.starts_with("~/") {
        option_representing_host_home_directory?.join(path_slice_representing_raw_resource_path.strip_prefix("~").ok()?)
    } else if string_slice_representing_original_resource_argument.starts_with("~") {
        return None;
    } else if path_slice_representing_raw_resource_path.is_absolute() {
        path_slice_representing_raw_resource_path.to_path_buf()
    } else {
        path_slice_representing_host_current_directory.join(path_slice_representing_raw_resource_path)
    };

    let path_buf_representing_canonicalized_host_resource_file = std::fs::canonicalize(path_buf_representing_candidate_host_resource_path).ok()?;

    if !std::fs::metadata(&path_buf_representing_canonicalized_host_resource_file).ok()?.is_file() {
        return None;
    }

    Some(path_buf_representing_canonicalized_host_resource_file)
}

/// 从已经完成结构调整的参数集合中统一发现次级物理资源。
/// 不改变原始参数内容、顺序及数量。
fn discover_secondary_resources_from_argument_collections(
    slice_of_strings_representing_launcher_prefix_commands: &[String],
    slice_of_strings_representing_remaining_execution_arguments: &[String],
    path_slice_representing_host_current_directory: &Path,
    option_representing_host_home_directory: Option<&Path>,
) -> Vec<DiscoveredSecondaryResource> {
    let mut vector_of_discovered_secondary_resources = Vec::new();

    for (
        secondary_resource_argument_origin_representing_argument_collection,
        slice_of_strings_representing_candidate_arguments,
    ) in [
        (
            SecondaryResourceArgumentOrigin::LauncherPrefixArgument,
            slice_of_strings_representing_launcher_prefix_commands,
        ),
        (
            SecondaryResourceArgumentOrigin::RemainingExecutionArgument,
            slice_of_strings_representing_remaining_execution_arguments,
        ),
    ] {
        for (
            unsigned_integer_representing_argument_index_within_collection,
            string_representing_original_resource_argument,
        ) in slice_of_strings_representing_candidate_arguments.iter().enumerate() {
            if let Some(
                path_buf_representing_canonicalized_host_resource_file,
            ) = resolve_secondary_resource_path(
                string_representing_original_resource_argument,
                path_slice_representing_host_current_directory,
                option_representing_host_home_directory,
            ) {
                vector_of_discovered_secondary_resources.push(
                    DiscoveredSecondaryResource {
                        secondary_resource_argument_origin_representing_argument_collection,
                        unsigned_integer_representing_argument_index_within_collection,
                        string_representing_original_resource_argument:
                            string_representing_original_resource_argument.clone(),
                        path_buf_representing_canonicalized_host_resource_file,
                    },
                );
            }
        }
    }

    vector_of_discovered_secondary_resources
}

/// 检查宿主物理文件是否具备基本执行条件，并返回规范化路径。
fn probe_engine_executable(path_slice_representing_candidate_wine_engine_executable: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;

    let filesystem_metadata_representing_candidate_engine_file = std::fs::metadata(path_slice_representing_candidate_wine_engine_executable).ok()?;

    if !filesystem_metadata_representing_candidate_engine_file.is_file() || filesystem_metadata_representing_candidate_engine_file.permissions().mode() & 0o111 == 0 {
        return None;
    }

    std::fs::canonicalize(path_slice_representing_candidate_wine_engine_executable).ok()
}

/// 独立的 Wine 引擎探针，不复用 Windows 目标文件发现规则。
fn resolve_engine_binary_path(
    string_slice_representing_raw_wine_engine_entry: &str,
    option_representing_host_path_environment_variable: Option<&std::ffi::OsStr>,
    path_slice_representing_host_current_directory: &Path,
    option_representing_host_home_directory: Option<&Path>,
) -> Option<PathBuf> {
    if string_slice_representing_raw_wine_engine_entry.is_empty() {
        return None;
    }

    let path_slice_representing_raw_wine_engine_entry = Path::new(string_slice_representing_raw_wine_engine_entry);

    // 显式路径：不进行 PATH 搜寻。
    if string_slice_representing_raw_wine_engine_entry.contains("/") || path_slice_representing_raw_wine_engine_entry.starts_with("~") {
        let path_buf_representing_expanded_wine_engine_path = if path_slice_representing_raw_wine_engine_entry.starts_with("~") {
            option_representing_host_home_directory?.join(path_slice_representing_raw_wine_engine_entry.strip_prefix("~").ok()?)
        } else {
            path_slice_representing_raw_wine_engine_entry.to_path_buf()
        };

        let path_buf_representing_candidate_wine_engine_executable = if path_buf_representing_expanded_wine_engine_path.is_absolute() {
            path_buf_representing_expanded_wine_engine_path
        } else {
            path_slice_representing_host_current_directory.join(path_buf_representing_expanded_wine_engine_path)
        };

        return probe_engine_executable(&path_buf_representing_candidate_wine_engine_executable);
    }

    // 裸命令：严格按照 PATH 顺序探测。
    for path_buf_representing_directory_from_host_path in std::env::split_paths(option_representing_host_path_environment_variable?) {
        let path_buf_representing_absolute_engine_search_directory = if path_buf_representing_directory_from_host_path.is_absolute() {
            path_buf_representing_directory_from_host_path
        } else {
            path_slice_representing_host_current_directory.join(path_buf_representing_directory_from_host_path)
        };

        if let Some(path_buf_representing_canonicalized_wine_engine_executable) =
            probe_engine_executable(&path_buf_representing_absolute_engine_search_directory.join(path_slice_representing_raw_wine_engine_entry))
        {
            return Some(path_buf_representing_canonicalized_wine_engine_executable);
        }
    }

    None
}


// ==========================================
// 🧠 阶段 3：多参数扫描器与意图结算核心引擎
// ==========================================

/// 内部临时数据结构：用于在扫描器、前缀注入器和结算器之间传递中间状态
struct IntermediateScannedArgumentsCollection {
    option_representing_primary_target_raw_input: Option<String>,
    option_representing_absolute_path_to_primary_target_executable: Option<PathBuf>,
    vector_of_strings_representing_launcher_prefix_commands: Vec<String>,
    vector_of_strings_representing_remaining_cli_arguments: Vec<String>,
    boolean_flag_indicating_primary_target_found: bool,
}

/// 锚定 CLI 首参数为执行入口，其余参数仅参与资源发现。
/// 物理探测不得改变原始参数顺序或推导启动器前缀。
fn collect_cli_target_and_arguments(
    intermediate_scanned_arguments_collection: &mut IntermediateScannedArgumentsCollection,
    vector_of_strings_representing_raw_target_and_arguments: Vec<String>,
    option_representing_active_engine_bin_dir: Option<&Path>,
) {
    let mut iterator_over_raw_target_and_execution_arguments = vector_of_strings_representing_raw_target_and_arguments.into_iter();

    let Some(string_representing_raw_primary_target) = iterator_over_raw_target_and_execution_arguments.next() else {
        return;
    };

    if let Some(path_buf_representing_resolved_primary_target_file) =
        probe_host_physical_entity(&string_representing_raw_primary_target, option_representing_active_engine_bin_dir)
    {
        intermediate_scanned_arguments_collection.boolean_flag_indicating_primary_target_found = true;
        intermediate_scanned_arguments_collection.option_representing_absolute_path_to_primary_target_executable =
            Some(path_buf_representing_resolved_primary_target_file);
    }

    intermediate_scanned_arguments_collection.option_representing_primary_target_raw_input =
        Some(string_representing_raw_primary_target);

    intermediate_scanned_arguments_collection
        .vector_of_strings_representing_remaining_cli_arguments
        .extend(iterator_over_raw_target_and_execution_arguments);
}

/// 子步骤 3.1：执行多参数物理探针扫描，基于模式严格互斥原则处理 CLI 与 TOML
fn scan_and_collect_physical_entities_and_prefixes(
    vector_of_strings_representing_raw_target_and_arguments: Vec<String>,
    sandbox_context_representing_runtime_environment: &SandboxContext,
    option_representing_active_engine_bin_dir: Option<&Path>,
) -> IntermediateScannedArgumentsCollection {
    let configuration_pyramid_representing_all_layers = &sandbox_context_representing_runtime_environment.configuration_pyramid_representing_all_layers;

    let mut intermediate_scanned_arguments_collection = IntermediateScannedArgumentsCollection {
        option_representing_primary_target_raw_input: None,
        option_representing_absolute_path_to_primary_target_executable: None,
        vector_of_strings_representing_launcher_prefix_commands: Vec::new(),
        vector_of_strings_representing_remaining_cli_arguments: Vec::new(),
        boolean_flag_indicating_primary_target_found: false,
    };

    // 模式严格互斥分流：CLI 覆盖模式 vs TOML 默认模式
    if !vector_of_strings_representing_raw_target_and_arguments.is_empty() {
        // =====================================================================
        // 【模式 A：CLI 绝对直通模式】
        // 命令行传了位置参数！完全使用 CLI 传入的参数链跑探针，忽略 TOML/ENV 里的 EXE 变量
        // =====================================================================
        
        // 友好提示：检测 TOML/ENV 中是否存在将被绕过的目标配置，若存在则提醒用户
        let string_representing_ignored_toml_exe_path = configuration_pyramid_representing_all_layers.resolve_configuration_value("WINER_EXE_PATH", "");
        let string_representing_ignored_toml_exe_pre = configuration_pyramid_representing_all_layers.resolve_configuration_value("WINER_EXE_PRE", "");
        let string_representing_ignored_toml_exe_args = configuration_pyramid_representing_all_layers.resolve_configuration_value("WINER_EXE_ARGS", "");

        if !string_representing_ignored_toml_exe_path.is_empty()
            || !string_representing_ignored_toml_exe_pre.is_empty()
            || !string_representing_ignored_toml_exe_args.is_empty()
        {
            eprintln!("[bwrap-winer] NOTICE: Positional CLI arguments detected. Bypassing profile target configurations (WINER_EXE_PATH / WINER_EXE_PRE / WINER_EXE_ARGS) for this session.");
        }

        // CLI 首参数是 Wine 执行入口，后续参数不得抢占主目标。
        collect_cli_target_and_arguments(
            &mut intermediate_scanned_arguments_collection,
            vector_of_strings_representing_raw_target_and_arguments,
            option_representing_active_engine_bin_dir,
        );
    } else {
        // =====================================================================
        // 【模式 B：纯 TOML / ENV 配置模式】
        // 命令行无位置参数！精确绑定 WINER_EXE_PRE、WINER_EXE_PATH 与 WINER_EXE_ARGS
        // =====================================================================
        
        // 1. 锚定主目标 (WINER_EXE_PATH)
        let string_representing_resolved_exe_path = configuration_pyramid_representing_all_layers.resolve_configuration_value("WINER_EXE_PATH", "");
        if string_representing_resolved_exe_path.is_empty() {
            eprintln!("[bwrap-winer] CRITICAL ERROR: Target executable could not be resolved from ENV, or TOML configs.");
            std::process::exit(1);
        }
        
        intermediate_scanned_arguments_collection.option_representing_primary_target_raw_input = Some(string_representing_resolved_exe_path.clone());
        if let Some(path_buf_representing_primary_physical_path) = probe_host_physical_entity(&string_representing_resolved_exe_path, option_representing_active_engine_bin_dir) {
            intermediate_scanned_arguments_collection.boolean_flag_indicating_primary_target_found = true;
            intermediate_scanned_arguments_collection.option_representing_absolute_path_to_primary_target_executable = Some(path_buf_representing_primary_physical_path);
        }

        // 2. 原样收集前缀参数，次级资源发现由后续统一阶段负责。
        let string_representing_resolved_prefix_cmd =
            configuration_pyramid_representing_all_layers.resolve_configuration_value("WINER_EXE_PRE", "");

        intermediate_scanned_arguments_collection.vector_of_strings_representing_launcher_prefix_commands =
            string_representing_resolved_prefix_cmd
                .split_whitespace()
                .map(String::from)
                .collect();

        // 3. 收集主目标参数 (WINER_EXE_ARGS)
        let string_representing_resolved_exe_args = configuration_pyramid_representing_all_layers.resolve_configuration_value("WINER_EXE_ARGS", "");
        for string_slice_representing_arg_token in string_representing_resolved_exe_args.split_whitespace() {
            if !string_slice_representing_arg_token.is_empty() {
                intermediate_scanned_arguments_collection.vector_of_strings_representing_remaining_cli_arguments.push(string_slice_representing_arg_token.to_string());
            }
        }
    }

    intermediate_scanned_arguments_collection
}

/// 判断指令是否已经声明 Explorer 或虚拟桌面。
fn is_virtual_desktop_command(string_slice_representing_candidate_wine_command: &str) -> bool {
    let string_representing_lowercase_wine_command = string_slice_representing_candidate_wine_command.to_ascii_lowercase();

    string_representing_lowercase_wine_command == "explorer"
        || string_representing_lowercase_wine_command == "explorer.exe"
        || string_representing_lowercase_wine_command.starts_with("/desktop=")
        || string_representing_lowercase_wine_command.starts_with("-desktop=")
}

/// 在目标分类完成后注入虚拟桌面前缀。
fn inject_virtual_desktop_prefix_if_configured_and_safe(
    target_specification_representing_classified_execution: &mut TargetSpecification,
    string_slice_representing_configured_desktop_resolution: &str,
) {
    if string_slice_representing_configured_desktop_resolution.is_empty() {
        return;
    }

    let boolean_flag_indicating_existing_virtual_desktop_prefix = target_specification_representing_classified_execution
        .vector_of_strings_representing_launcher_prefix_commands
        .iter()
        .any(|string_representing_launcher_prefix_argument| is_virtual_desktop_command(string_representing_launcher_prefix_argument));

    let boolean_flag_indicating_primary_target_is_virtual_desktop_command = match
        &target_specification_representing_classified_execution.target_category_enum_representing_execution_type
    {
        TargetCategory::VirtualWineCommand {
            string_representing_command_name,
        } => is_virtual_desktop_command(
            string_representing_command_name,
        ),

        TargetCategory::WineMulticallTool {
            string_representing_subcommand_name,
        } => is_virtual_desktop_command(
            string_representing_subcommand_name,
        ),

        _ => false,
    };

    if boolean_flag_indicating_existing_virtual_desktop_prefix || boolean_flag_indicating_primary_target_is_virtual_desktop_command {
        return;
    }

    let string_representing_virtual_desktop_argument =
        format!("/desktop=sandbox,{}", string_slice_representing_configured_desktop_resolution);

    target_specification_representing_classified_execution.vector_of_strings_representing_launcher_prefix_commands
        .insert(0, string_representing_virtual_desktop_argument);

    target_specification_representing_classified_execution.vector_of_strings_representing_launcher_prefix_commands
        .insert(0, String::from("explorer"));
}

/// 目标分类：执行 VFS 解引用比对，决算出最终的强类型 TargetCategory 意图分类
/// 架构回归纯粹：由于探针已经具备引擎优先视野，这里直接恢复最纯粹的原版解引用对比！
fn disambiguate_target_intent_and_build_specification(
    mut intermediate_scanned_arguments_collection: IntermediateScannedArgumentsCollection,
    path_buf_representing_secured_engine_path: PathBuf,
) -> TargetSpecification {
    let target_category_enum_representing_execution_type: TargetCategory;
    
    if intermediate_scanned_arguments_collection.boolean_flag_indicating_primary_target_found {
        let path_buf_representing_physical_absolute_path = intermediate_scanned_arguments_collection.option_representing_absolute_path_to_primary_target_executable.clone().unwrap();
        
        let mut boolean_flag_indicating_is_wine_multicall_symlink = false;
        
        if let (Ok(path_buf_representing_real_target), Ok(path_buf_representing_real_engine)) = (
            std::fs::canonicalize(&path_buf_representing_physical_absolute_path),
            std::fs::canonicalize(&path_buf_representing_secured_engine_path)
        ) {
            if path_buf_representing_real_target == path_buf_representing_real_engine {
                boolean_flag_indicating_is_wine_multicall_symlink = true;
            }
        }

        if boolean_flag_indicating_is_wine_multicall_symlink {
            // 分支 3A: 确认为 Wine 多路复用工具
            target_category_enum_representing_execution_type = TargetCategory::WineMulticallTool {
                string_representing_subcommand_name: intermediate_scanned_arguments_collection.option_representing_primary_target_raw_input.clone().unwrap(),
            };
            // 物理路径重置为空，彻底防范家目录穿透挂载
            intermediate_scanned_arguments_collection.option_representing_absolute_path_to_primary_target_executable = None;
        } else {
            // 分支 3B: 宿主机外部物理文件
            if check_if_file_is_linux_native_elf(&path_buf_representing_physical_absolute_path) {
                eprintln!("[bwrap-winer] SECURITY BLOCK: '{:?}' is a native Linux ELF binary.", path_buf_representing_physical_absolute_path);
                eprintln!("[bwrap-winer] Refusing to run native Linux programs to prevent sandbox escape.");
                std::process::exit(1);
            } else {
                target_category_enum_representing_execution_type = TargetCategory::PhysicalWindowsExecutable {
                    path_buf_representing_host_absolute_path: path_buf_representing_physical_absolute_path,
                };
            }
        }
    } else {
        // Mode A 与 Mode B 均已显式锚定执行入口。
        // 物理探测未命中时，保留原始 Wine 命令。
        let Some(string_representing_raw_virtual_wine_command) =
            intermediate_scanned_arguments_collection.option_representing_primary_target_raw_input.clone()
        else {
            eprintln!(
                "[bwrap-winer] CRITICAL ERROR: Execution pipeline failed to establish any target command."
            );
            std::process::exit(1);
        };

        target_category_enum_representing_execution_type =
            TargetCategory::VirtualWineCommand {
                string_representing_command_name: string_representing_raw_virtual_wine_command,
            };
    }

    TargetSpecification {
        string_representing_raw_user_input_target: intermediate_scanned_arguments_collection.option_representing_primary_target_raw_input.unwrap(),
        option_representing_absolute_path_to_primary_target_executable: intermediate_scanned_arguments_collection.option_representing_absolute_path_to_primary_target_executable,
        vector_of_strings_representing_launcher_prefix_commands: intermediate_scanned_arguments_collection.vector_of_strings_representing_launcher_prefix_commands,
        vector_of_discovered_secondary_resources: Vec::new(),
        target_category_enum_representing_execution_type,
        vector_of_strings_representing_remaining_cli_arguments: intermediate_scanned_arguments_collection.vector_of_strings_representing_remaining_cli_arguments,
    }
}

/// 判断规范化后的入口是否已被基础只读文件系统覆盖。
fn is_engine_covered_by_base_filesystem(path_slice_representing_canonicalized_wine_engine_executable: &Path) -> bool {
    [
        "/usr", "/etc", "/sys", "/proc",
        "/bin", "/sbin", "/lib", "/lib64",
    ].iter().any(|string_slice_representing_base_filesystem_root| path_slice_representing_canonicalized_wine_engine_executable.starts_with(Path::new(string_slice_representing_base_filesystem_root)))
}

/// 检查目录结构证据，拒绝指向 Runner 外部的符号链接。
fn is_contained_runner_directory(path_slice_representing_candidate_runner_directory: &Path, path_slice_representing_runner_root_directory: &Path) -> bool {
    std::fs::canonicalize(path_slice_representing_candidate_runner_directory)
        .map(|path_buf_representing_canonicalized_candidate_directory| path_buf_representing_canonicalized_candidate_directory.is_dir() && path_buf_representing_canonicalized_candidate_directory.starts_with(path_slice_representing_runner_root_directory))
        .unwrap_or(false)
}

/// 判断推导出的目录是否具备独立 Wine Runner 的基本结构。
fn has_independent_runner_layout(
    path_slice_representing_canonicalized_wine_engine_executable: &Path,
    path_slice_representing_runner_root_directory: &Path,
) -> bool {
    if !path_slice_representing_canonicalized_wine_engine_executable.starts_with(path_slice_representing_runner_root_directory) {
        return false;
    }

    let Some(path_slice_representing_wine_engine_parent_directory) = path_slice_representing_canonicalized_wine_engine_executable.parent() else {
        return false;
    };

    let Some(path_buf_representing_canonicalized_wineserver_executable) =
        probe_engine_executable(&path_slice_representing_wine_engine_parent_directory.join("wineserver"))
    else {
        return false;
    };

    if !path_buf_representing_canonicalized_wineserver_executable.starts_with(path_slice_representing_runner_root_directory) || path_buf_representing_canonicalized_wineserver_executable == path_slice_representing_canonicalized_wine_engine_executable {
        return false;
    }

    [
        "lib/wine",
        "lib64/wine",
        "files/lib/wine",
        "files/lib64/wine",
    ].iter().any(|string_slice_representing_relative_runner_library_directory| {
        is_contained_runner_directory(
            &path_slice_representing_runner_root_directory.join(string_slice_representing_relative_runner_library_directory),
            path_slice_representing_runner_root_directory,
        )
    })
}

/// 将入口位置、Runner 结构与自动挂载授权统一结算。
fn resolve_wine_engine_access_policy(
    path_slice_representing_canonicalized_wine_engine_executable: &Path,
    path_slice_representing_host_home_directory: &Path,
) -> WineEngineAccessPolicy {
    if is_engine_covered_by_base_filesystem(path_slice_representing_canonicalized_wine_engine_executable) {
        return WineEngineAccessPolicy::BaseFilesystem;
    }

    if let Some(path_buf_representing_inferred_runner_root_directory) =
        resolve_wine_runner_root_directory_from_binary_path(path_slice_representing_canonicalized_wine_engine_executable)
    {
        let boolean_flag_indicating_prohibited_runner_root_directory =
            crate::sandbox_mount_pipeline::
                determine_if_path_is_prohibited_shared_system_directory(
                    &path_buf_representing_inferred_runner_root_directory,
                    path_slice_representing_host_home_directory,
                );

        // 禁止将宿主 HOME 的祖先目录识别为独立 Runner。
        if !boolean_flag_indicating_prohibited_runner_root_directory
            && !path_slice_representing_host_home_directory.starts_with(&path_buf_representing_inferred_runner_root_directory)
            && has_independent_runner_layout(path_slice_representing_canonicalized_wine_engine_executable, &path_buf_representing_inferred_runner_root_directory)
        {
            return WineEngineAccessPolicy::RunnerDirectory(path_buf_representing_inferred_runner_root_directory);
        }
    }

    WineEngineAccessPolicy::ExecutableOnly
}

/// 统一结算 Wine 入口，后续阶段不再重复选择引擎。
pub fn resolve_wine_engine(
    sandbox_context_representing_runtime_environment: &SandboxContext,
    option_representing_cli_custom_wine_path: &Option<String>,
) -> ResolvedWineEngine {
    let string_representing_raw_wine_engine_entry = option_representing_cli_custom_wine_path.clone().unwrap_or_else(|| {
        sandbox_context_representing_runtime_environment.configuration_pyramid_representing_all_layers
            .resolve_configuration_value("WINER_WINE_PATH", "wine")
    });

    if string_representing_raw_wine_engine_entry.is_empty() {
        eprintln!("[bwrap-winer] CRITICAL ERROR: Wine entry is empty.");
        std::process::exit(1);
    }

    let option_representing_host_path_environment_variable = std::env::var_os("PATH");
    let option_representing_host_home_directory = std::env::var_os("HOME").map(PathBuf::from);

    let path_buf_representing_host_current_directory = std::env::current_dir().unwrap_or_else(|error_representing_failed_current_directory_resolution| {
        eprintln!(
            "[bwrap-winer] CRITICAL ERROR: Cannot resolve working directory: {}",
            error_representing_failed_current_directory_resolution
        );
        std::process::exit(1);
    });

    let path_buf_representing_canonicalized_wine_engine_executable = resolve_engine_binary_path(
        &string_representing_raw_wine_engine_entry,
        option_representing_host_path_environment_variable.as_deref(),
        &path_buf_representing_host_current_directory,
        option_representing_host_home_directory.as_deref(),
    ).unwrap_or_else(|| {
        eprintln!(
            "[bwrap-winer] CRITICAL ERROR: Wine entry {:?} was not found or is not executable.",
            string_representing_raw_wine_engine_entry
        );
        std::process::exit(1);
    });

    let wine_engine_access_policy_representing_automatic_filesystem_authorization = resolve_wine_engine_access_policy(
        &path_buf_representing_canonicalized_wine_engine_executable,
        &sandbox_context_representing_runtime_environment.path_buf_representing_host_home_directory,
    );

    ResolvedWineEngine {
        path_buf_representing_canonicalized_wine_engine_executable,
        wine_engine_access_policy_representing_automatic_filesystem_authorization,
    }
}

/// 主协调器：执行基于“双轨意图-现实对照”的零白名单解引用与分类算法。
pub fn resolve_target_executable_and_validate_via_multi_arg_scanner(
    vector_of_strings_representing_raw_target_and_arguments: Vec<String>,
    sandbox_context_representing_runtime_environment: &SandboxContext,
    resolved_wine_engine_representing_selected_execution_engine: &ResolvedWineEngine,
) -> TargetSpecification {
    let path_buf_representing_secured_engine_path =
        resolved_wine_engine_representing_selected_execution_engine.path_buf_representing_canonicalized_wine_engine_executable.clone();
    let option_representing_active_engine_bin_dir =
        path_buf_representing_secured_engine_path.parent();

    // 步骤 1：扫描 (已融入 CLI 覆盖 vs TOML 默认的严格互斥)
    let intermediate_scanned_arguments_collection = scan_and_collect_physical_entities_and_prefixes(
        vector_of_strings_representing_raw_target_and_arguments,
        sandbox_context_representing_runtime_environment,
        option_representing_active_engine_bin_dir,
    );

    // 步骤 2：完成目标分类，明确主目标与参数边界。
    let mut target_specification_representing_classified_execution = disambiguate_target_intent_and_build_specification(
        intermediate_scanned_arguments_collection,
        path_buf_representing_secured_engine_path,
    );

    // 步骤 3：仅对已结算的目标实体注入虚拟桌面前缀。
    let string_representing_configured_desktop_resolution = sandbox_context_representing_runtime_environment
        .configuration_pyramid_representing_all_layers
        .resolve_configuration_value("WINER_DESKTOP", "");

    inject_virtual_desktop_prefix_if_configured_and_safe(
        &mut target_specification_representing_classified_execution,
        &string_representing_configured_desktop_resolution,
    );

    // 步骤 4：参数结构已经稳定，统一发现次级物理资源。
    match std::env::current_dir() {
        Ok(path_buf_representing_host_current_directory) => {
            target_specification_representing_classified_execution.vector_of_discovered_secondary_resources =
                discover_secondary_resources_from_argument_collections(
                    &target_specification_representing_classified_execution.vector_of_strings_representing_launcher_prefix_commands,
                    &target_specification_representing_classified_execution.vector_of_strings_representing_remaining_cli_arguments,
                    &path_buf_representing_host_current_directory,
                    Some(
                        &sandbox_context_representing_runtime_environment
                            .path_buf_representing_host_home_directory,
                    ),
                );
        }

        Err(error_representing_failed_current_directory_resolution) => {
            eprintln!(
                "[bwrap-winer] WARNING: Cannot establish host current directory for secondary resource discovery: {}.",
                error_representing_failed_current_directory_resolution,
            );
        }
    }

    target_specification_representing_classified_execution
}

// ==========================================
// Wine 引擎路径解析回归测试
// ==========================================

#[cfg(test)]
mod engine_resolution_tests {
    use super::*;
    use std::fs;
    use std::ffi::OsString;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    struct Fixture {
        root: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            loop {
                let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
                let root = std::env::temp_dir().join(format!(
                    "bwrap-winer-engine-test-{}-{}",
                    std::process::id(),
                    id
                ));

                match fs::create_dir(&root) {
                    Ok(()) => return Self {
                        root: fs::canonicalize(root).unwrap(),
                    },
                    Err(error)
                        if error.kind() == std::io::ErrorKind::AlreadyExists =>
                    {
                        continue;
                    }
                    Err(error) => panic!("Cannot create fixture: {}", error),
                }
            }
        }

        fn file(&self, relative: &str, mode: u32) -> PathBuf {
            let path = self.root.join(relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, "#!/bin/sh\nexit 0\n").unwrap();
            fs::set_permissions(
                &path,
                fs::Permissions::from_mode(mode),
            ).unwrap();
            path
        }

        fn search_path(&self, directories: &[&str]) -> OsString {
            std::env::join_paths(
                directories.iter().map(|directory| self.root.join(directory))
            ).unwrap()
        }

        fn resolve(
            &self,
            entry: &str,
            search_path: Option<&std::ffi::OsStr>,
        ) -> Option<PathBuf> {
            resolve_engine_binary_path(
                entry,
                search_path,
                &self.root,
                Some(&self.root),
            )
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn resolves_absolute_entry() {
        let fixture = Fixture::new();
        let wine = fixture.file("runner/bin/wine", 0o755);

        assert_eq!(
            fixture.resolve(wine.to_str().unwrap(), None),
            Some(wine)
        );
    }

    #[test]
    fn resolves_relative_entry() {
        let fixture = Fixture::new();
        let wine = fixture.file("runner/bin/wine", 0o755);

        assert_eq!(
            fixture.resolve("./runner/bin/wine", None),
            Some(wine)
        );
    }

    #[test]
    fn expands_home_directory() {
        let fixture = Fixture::new();
        let wine = fixture.file("runner/bin/wine", 0o755);

        assert_eq!(
            fixture.resolve("~/runner/bin/wine", None),
            Some(wine)
        );
    }

    #[test]
    fn respects_path_order() {
        let fixture = Fixture::new();
        let first = fixture.file("first/wine", 0o755);
        fixture.file("second/wine", 0o755);
        let path = fixture.search_path(&["first", "second"]);

        assert_eq!(
            fixture.resolve("wine", Some(&path)),
            Some(first)
        );
    }

    #[test]
    fn skips_non_executable_path_candidate() {
        let fixture = Fixture::new();
        fixture.file("first/wine", 0o644);
        let wine = fixture.file("second/wine", 0o755);
        let path = fixture.search_path(&["first", "second"]);

        assert_eq!(
            fixture.resolve("wine", Some(&path)),
            Some(wine)
        );
    }

    #[test]
    fn skips_directory_path_candidate() {
        let fixture = Fixture::new();
        fs::create_dir_all(fixture.root.join("first/wine")).unwrap();
        let wine = fixture.file("second/wine", 0o755);
        let path = fixture.search_path(&["first", "second"]);

        assert_eq!(
            fixture.resolve("wine", Some(&path)),
            Some(wine)
        );
    }

    #[test]
    fn canonicalizes_wine64_symlink() {
        let fixture = Fixture::new();
        let wine = fixture.file("bin/wine", 0o755);
        symlink("wine", fixture.root.join("bin/wine64")).unwrap();
        let path = fixture.search_path(&["bin"]);

        assert_eq!(
            fixture.resolve("wine64", Some(&path)),
            Some(wine)
        );
    }

    #[test]
    fn accepts_shell_entry() {
        let fixture = Fixture::new();
        let wine = fixture.file("bin/wine", 0o755);
        let path = fixture.search_path(&["bin"]);

        assert_eq!(
            fixture.resolve("wine", Some(&path)),
            Some(wine)
        );
    }

    #[test]
    fn does_not_append_exe_extension() {
        let fixture = Fixture::new();
        fixture.file("bin/wine.exe", 0o755);
        let path = fixture.search_path(&["bin"]);

        assert_eq!(fixture.resolve("wine", Some(&path)), None);
    }

    #[test]
    fn does_not_fallback_to_current_directory() {
        let fixture = Fixture::new();
        fixture.file("wine", 0o755);
        let path = fixture.search_path(&["bin"]);

        assert_eq!(fixture.resolve("wine", Some(&path)), None);
        assert_eq!(fixture.resolve("wine", None), None);
    }

    #[test]
    fn respects_explicit_current_directory_in_path() {
        let fixture = Fixture::new();
        let wine = fixture.file("wine", 0o755);
        let path = OsString::from(".");

        assert_eq!(
            fixture.resolve("wine", Some(&path)),
            Some(wine)
        );
    }

    #[test]
    fn resolves_relative_path_directory() {
        let fixture = Fixture::new();
        let wine = fixture.file("bin/wine", 0o755);
        let path = OsString::from("bin");

        assert_eq!(
            fixture.resolve("wine", Some(&path)),
            Some(wine)
        );
    }

    #[test]
    fn respects_empty_path_component() {
        let fixture = Fixture::new();
        let wine = fixture.file("wine", 0o755);
        let path = OsString::from(":missing");

        assert_eq!(
            fixture.resolve("wine", Some(&path)),
            Some(wine)
        );
    }

    #[test]
    fn rejects_missing_and_empty_entries() {
        let fixture = Fixture::new();

        assert_eq!(fixture.resolve("./missing/wine", None), None);
        assert_eq!(fixture.resolve("", None), None);
    }

    #[test]
    fn rejects_non_executable_explicit_entry() {
        let fixture = Fixture::new();
        fixture.file("bin/wine", 0o644);

        assert_eq!(fixture.resolve("./bin/wine", None), None);
    }

    #[test]
    fn skips_broken_symlink() {
        let fixture = Fixture::new();
        fs::create_dir_all(fixture.root.join("first")).unwrap();
        symlink("missing", fixture.root.join("first/wine")).unwrap();

        let wine = fixture.file("second/wine", 0o755);
        let path = fixture.search_path(&["first", "second"]);

        assert_eq!(
            fixture.resolve("wine", Some(&path)),
            Some(wine)
        );
    }
}

#[cfg(test)]
mod engine_access_policy_tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT_ID: AtomicUsize = AtomicUsize::new(0);

    struct Fixture {
        root: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            loop {
                let root = std::env::temp_dir().join(format!(
                    "bwrap-winer-policy-test-{}-{}",
                    std::process::id(),
                    NEXT_ID.fetch_add(1, Ordering::Relaxed),
                ));

                match fs::create_dir(&root) {
                    Ok(()) => {
                        return Self {
                            root: fs::canonicalize(root).unwrap(),
                        };
                    }
                    Err(error)
                        if error.kind() == std::io::ErrorKind::AlreadyExists =>
                    {
                        continue;
                    }
                    Err(error) => panic!("Cannot create fixture: {error}"),
                }
            }
        }

        fn executable(&self, relative: &str) -> PathBuf {
            let path = self.root.join(relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, b"#!/bin/sh\nexit 0\n").unwrap();
            fs::set_permissions(
                &path,
                fs::Permissions::from_mode(0o755),
            ).unwrap();
            path
        }

        fn directory(&self, relative: &str) -> PathBuf {
            let path = self.root.join(relative);
            fs::create_dir_all(&path).unwrap();
            path
        }

        fn policy(&self, binary: &Path) -> WineEngineAccessPolicy {
            resolve_wine_engine_access_policy(
                binary,
                &self.root.join("host-home"),
            )
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn system_wine_uses_base_filesystem() {
        assert_eq!(
            resolve_wine_engine_access_policy(
                Path::new("/usr/bin/wine"),
                Path::new("/home/test-user"),
            ),
            WineEngineAccessPolicy::BaseFilesystem,
        );
    }

    #[test]
    fn base_filesystem_matching_is_component_aware() {
        assert!(!is_engine_covered_by_base_filesystem(
            Path::new("/usr-custom/bin/wine")
        ));
    }

    #[test]
    fn recognizes_standalone_runner() {
        let f = Fixture::new();
        let wine = f.executable("runner/bin/wine");
        f.executable("runner/bin/wineserver");
        f.directory("runner/lib/wine");

        assert_eq!(
            f.policy(&wine),
            WineEngineAccessPolicy::RunnerDirectory(
                f.root.join("runner")
            ),
        );
    }

    #[test]
    fn recognizes_lib64_runner() {
        let f = Fixture::new();
        let wine = f.executable("runner/bin/wine");
        f.executable("runner/bin/wineserver");
        f.directory("runner/lib64/wine");

        assert_eq!(
            f.policy(&wine),
            WineEngineAccessPolicy::RunnerDirectory(
                f.root.join("runner")
            ),
        );
    }

    #[test]
    fn recognizes_proton_files_layout() {
        let f = Fixture::new();
        let wine = f.executable("runner/files/bin/wine");
        f.executable("runner/files/bin/wineserver");
        f.directory("runner/files/lib/wine");

        assert_eq!(
            f.policy(&wine),
            WineEngineAccessPolicy::RunnerDirectory(
                f.root.join("runner")
            ),
        );
    }

    #[test]
    fn recognizes_architecture_specific_bin_directory() {
        let f = Fixture::new();
        let wine = f.executable("runner/bin-arm64/wine");
        f.executable("runner/bin-arm64/wineserver");
        f.directory("runner/lib/wine");

        assert_eq!(
            f.policy(&wine),
            WineEngineAccessPolicy::RunnerDirectory(
                f.root.join("runner")
            ),
        );
    }

    #[test]
    fn unknown_layout_mounts_executable_only() {
        let f = Fixture::new();
        let wine = f.executable("shared/bin/wine");
        f.directory("shared/private");

        assert_eq!(
            f.policy(&wine),
            WineEngineAccessPolicy::ExecutableOnly,
        );
    }

    #[test]
    fn missing_wineserver_prevents_runner_mount() {
        let f = Fixture::new();
        let wine = f.executable("runner/bin/wine");
        f.directory("runner/lib/wine");

        assert_eq!(
            f.policy(&wine),
            WineEngineAccessPolicy::ExecutableOnly,
        );
    }

    #[test]
    fn missing_wine_library_prevents_runner_mount() {
        let f = Fixture::new();
        let wine = f.executable("runner/bin/wine");
        f.executable("runner/bin/wineserver");

        assert_eq!(
            f.policy(&wine),
            WineEngineAccessPolicy::ExecutableOnly,
        );
    }

    #[test]
    fn external_wineserver_symlink_prevents_runner_mount() {
        let f = Fixture::new();
        let wine = f.executable("runner/bin/wine");
        let external = f.executable("external/wineserver");
        f.directory("runner/lib/wine");

        symlink(
            external,
            f.root.join("runner/bin/wineserver"),
        ).unwrap();

        assert_eq!(
            f.policy(&wine),
            WineEngineAccessPolicy::ExecutableOnly,
        );
    }

    #[test]
    fn external_library_symlink_prevents_runner_mount() {
        let f = Fixture::new();
        let wine = f.executable("runner/bin/wine");
        f.executable("runner/bin/wineserver");
        f.directory("runner/lib");
        let external = f.directory("external/wine");

        symlink(
            external,
            f.root.join("runner/lib/wine"),
        ).unwrap();

        assert_eq!(
            f.policy(&wine),
            WineEngineAccessPolicy::ExecutableOnly,
        );
    }

    #[test]
    fn internal_library_symlink_is_accepted() {
        let f = Fixture::new();
        let wine = f.executable("runner/bin/wine");
        f.executable("runner/bin/wineserver");
        f.directory("runner/lib");
        let internal = f.directory("runner/runtime/wine");

        symlink(
            internal,
            f.root.join("runner/lib/wine"),
        ).unwrap();

        assert_eq!(
            f.policy(&wine),
            WineEngineAccessPolicy::RunnerDirectory(
                f.root.join("runner")
            ),
        );
    }

    #[test]
    fn wineserver_alias_to_entry_is_not_structure_evidence() {
        let f = Fixture::new();
        let wine = f.executable("runner/bin/wine");
        f.directory("runner/lib/wine");

        symlink(
            &wine,
            f.root.join("runner/bin/wineserver"),
        ).unwrap();

        assert_eq!(
            f.policy(&wine),
            WineEngineAccessPolicy::ExecutableOnly,
        );
    }

    #[test]
    fn host_home_cannot_be_runner_root() {
        let f = Fixture::new();
        let wine = f.executable("host-home/bin/wine");
        f.executable("host-home/bin/wineserver");
        f.directory("host-home/lib/wine");

        assert_eq!(
            f.policy(&wine),
            WineEngineAccessPolicy::ExecutableOnly,
        );
    }

    #[test]
    fn host_home_ancestor_cannot_be_runner_root() {
        let f = Fixture::new();
        let wine = f.executable("bin/wine");
        f.executable("bin/wineserver");
        f.directory("lib/wine");

        assert_eq!(
            f.policy(&wine),
            WineEngineAccessPolicy::ExecutableOnly,
        );
    }
}

#[cfg(test)]
mod target_classification_tests {
    use super::*;

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    fn virtual_scan(
        explicit_target: Option<&str>,
        prefixes: &[&str],
        arguments: &[&str],
    ) -> IntermediateScannedArgumentsCollection {
        IntermediateScannedArgumentsCollection {
            option_representing_primary_target_raw_input:
                explicit_target.map(String::from),
            option_representing_absolute_path_to_primary_target_executable:
                None,
            vector_of_strings_representing_launcher_prefix_commands:
                strings(prefixes),
            vector_of_strings_representing_remaining_cli_arguments:
                strings(arguments),
            boolean_flag_indicating_primary_target_found: false,
        }
    }

    fn classify(
        scanned: IntermediateScannedArgumentsCollection,
    ) -> TargetSpecification {
        disambiguate_target_intent_and_build_specification(
            scanned,
            PathBuf::from("/unused-test-runner/bin/wine"),
        )
    }

    fn assert_virtual_target(
        target: &TargetSpecification,
        command: &str,
        prefixes: &[&str],
        arguments: &[&str],
    ) {
        assert_eq!(
            target.target_category_enum_representing_execution_type,
            TargetCategory::VirtualWineCommand {
                string_representing_command_name: command.to_string(),
            },
        );

        assert_eq!(
            target.string_representing_raw_user_input_target,
            command,
        );

        assert_eq!(
            target.vector_of_strings_representing_launcher_prefix_commands,
            strings(prefixes),
        );

        assert_eq!(
            target.vector_of_strings_representing_remaining_cli_arguments,
            strings(arguments),
        );

        assert!(
            target
                .option_representing_absolute_path_to_primary_target_executable
                .is_none()
        );
    }

    #[test]
    fn config_virtual_target_without_prefix() {
        let target = classify(virtual_scan(
            Some("cmd"),
            &[],
            &["/c", "echo", "OK"],
        ));

        assert_virtual_target(
            &target,
            "cmd",
            &[],
            &["/c", "echo", "OK"],
        );
    }

    #[test]
    fn config_virtual_target_preserves_prefix_chain() {
        let target = classify(virtual_scan(
            Some("ver"),
            &["cmd", "/c"],
            &[],
        ));

        assert_virtual_target(
            &target,
            "ver",
            &["cmd", "/c"],
            &[],
        );
    }

    #[test]
    fn config_virtual_target_preserves_arguments() {
        let target = classify(virtual_scan(
            Some("virtual-command"),
            &["launcher", "option"],
            &["argument-one", "argument-two"],
        ));

        assert_virtual_target(
            &target,
            "virtual-command",
            &["launcher", "option"],
            &["argument-one", "argument-two"],
        );
    }

    #[test]
    fn cli_virtual_target_preserves_original_arguments() {
        let target = classify(virtual_scan(
            Some("cmd"),
            &[],
            &["/c", "echo OK"],
        ));

        assert_virtual_target(
            &target,
            "cmd",
            &[],
            &["/c", "echo OK"],
        );
    }

    #[test]
    fn cli_virtual_target_preserves_empty_and_spaced_arguments() {
        let target = classify(virtual_scan(
            Some("cmd"),
            &[],
            &["", "argument with spaces", "--option"],
        ));

        assert_virtual_target(
            &target,
            "cmd",
            &[],
            &["", "argument with spaces", "--option"],
        );
    }

    #[test]
    fn cli_virtual_target_without_arguments() {
        let target = classify(virtual_scan(
            Some("cmd"),
            &[],
            &[],
        ));

        assert_virtual_target(&target, "cmd", &[], &[]);
    }

    #[test]
    fn desktop_wraps_config_virtual_target() {
        let mut target = classify(virtual_scan(
            Some("cmd"),
            &[],
            &["/c", "exit"],
        ));

        inject_virtual_desktop_prefix_if_configured_and_safe(
            &mut target,
            "1280x720",
        );

        assert_virtual_target(
            &target,
            "cmd",
            &["explorer", "/desktop=sandbox,1280x720"],
            &["/c", "exit"],
        );
    }

    #[test]
    fn desktop_wraps_cli_virtual_target() {
        let mut target = classify(virtual_scan(
            Some("cmd"),
            &[],
            &["/c", "exit"],
        ));

        inject_virtual_desktop_prefix_if_configured_and_safe(
            &mut target,
            "1920x1080",
        );

        assert_virtual_target(
            &target,
            "cmd",
            &["explorer", "/desktop=sandbox,1920x1080"],
            &["/c", "exit"],
        );
    }

    #[test]
    fn desktop_precedes_existing_launcher_prefix() {
        let mut target = classify(virtual_scan(
            Some("ver"),
            &["cmd", "/c"],
            &[],
        ));

        inject_virtual_desktop_prefix_if_configured_and_safe(
            &mut target,
            "1280x720",
        );

        assert_virtual_target(
            &target,
            "ver",
            &[
                "explorer",
                "/desktop=sandbox,1280x720",
                "cmd",
                "/c",
            ],
            &[],
        );
    }

    #[test]
    fn disabled_desktop_preserves_target() {
        let mut target = classify(virtual_scan(
            Some("cmd"),
            &[],
            &["/c", "exit"],
        ));

        inject_virtual_desktop_prefix_if_configured_and_safe(
            &mut target,
            "",
        );

        assert_virtual_target(
            &target,
            "cmd",
            &[],
            &["/c", "exit"],
        );
    }

    #[test]
    fn existing_desktop_prefix_is_preserved() {
        let mut target = classify(virtual_scan(
            Some("cmd"),
            &["explorer", "/desktop=custom,800x600"],
            &[],
        ));

        inject_virtual_desktop_prefix_if_configured_and_safe(
            &mut target,
            "1280x720",
        );

        assert_virtual_target(
            &target,
            "cmd",
            &["explorer", "/desktop=custom,800x600"],
            &[],
        );
    }

    #[test]
    fn explorer_target_is_not_wrapped_again() {
        for command in ["explorer", "explorer.exe", "EXPLORER.EXE"] {
            let mut target = classify(virtual_scan(
                Some(command),
                &[],
                &["/desktop=custom,800x600"],
            ));

            inject_virtual_desktop_prefix_if_configured_and_safe(
                &mut target,
                "1280x720",
            );

            assert_virtual_target(
                &target,
                command,
                &[],
                &["/desktop=custom,800x600"],
            );
        }
    }

    #[test]
    fn desktop_injection_is_idempotent() {
        let mut target = classify(virtual_scan(
            Some("cmd"),
            &[],
            &[],
        ));

        for _ in 0..2 {
            inject_virtual_desktop_prefix_if_configured_and_safe(
                &mut target,
                "1280x720",
            );
        }

        assert_virtual_target(
            &target,
            "cmd",
            &["explorer", "/desktop=sandbox,1280x720"],
            &[],
        );
    }
}

#[cfg(test)]
mod cli_target_anchoring_tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    struct Fixture {
        root: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            loop {
                let root = std::env::temp_dir().join(format!(
                    "bwrap-winer-cli-test-{}-{}",
                    std::process::id(),
                    NEXT_ID.fetch_add(1, Ordering::Relaxed),
                ));

                match fs::create_dir(&root) {
                    Ok(()) => {
                        return Self {
                            root: fs::canonicalize(root).unwrap(),
                        };
                    }
                    Err(error)
                        if error.kind() == std::io::ErrorKind::AlreadyExists =>
                    {
                        continue;
                    }
                    Err(error) => panic!("{error}"),
                }
            }
        }

        fn file(&self, name: &str) -> PathBuf {
            let path = self.root.join(name);
            fs::write(&path, b"test fixture").unwrap();
            path
        }

        fn scan(
            &self,
            arguments: Vec<String>,
        ) -> IntermediateScannedArgumentsCollection {
            let mut scanned = IntermediateScannedArgumentsCollection {
                option_representing_primary_target_raw_input: None,
                option_representing_absolute_path_to_primary_target_executable:
                    None,
                vector_of_strings_representing_launcher_prefix_commands:
                    Vec::new(),
                vector_of_strings_representing_remaining_cli_arguments:
                    Vec::new(),
                boolean_flag_indicating_primary_target_found: false,
            };

            collect_cli_target_and_arguments(
                &mut scanned,
                arguments,
                Some(&self.root),
            );

            scanned
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn secondary_resource_ignores_existing_bare_filename() {
        let f = Fixture::new();
        f.file("setup.msi");
        f.file("echo");

        for argument in ["setup.msi", "echo", "--help", ""] {
            assert_eq!(
                resolve_secondary_resource_path(
                    argument, &f.root, Some(&f.root),
                ),
                None,
            );
        }
    }

    #[test]
    fn secondary_resource_accepts_explicit_absolute_path() {
        let f = Fixture::new();
        let file = f.file("setup.msi");

        assert_eq!(
            resolve_secondary_resource_path(
                file.to_str().unwrap(), &f.root, None,
            ),
            Some(file),
        );
    }

    #[test]
    fn secondary_resource_accepts_explicit_relative_path() {
        let f = Fixture::new();
        let file = f.file("setup.msi");

        assert_eq!(
            resolve_secondary_resource_path(
                "./setup.msi", &f.root, None,
            ),
            Some(file),
        );
    }

    #[test]
    fn secondary_resource_accepts_nested_relative_path() {
        let f = Fixture::new();
        fs::create_dir(f.root.join("resources")).unwrap();
        let file = f.file("resources/data.bin");

        assert_eq!(
            resolve_secondary_resource_path(
                "resources/data.bin", &f.root, None,
            ),
            Some(file),
        );
    }

    #[test]
    fn secondary_resource_accepts_parent_relative_path() {
        let f = Fixture::new();
        let file = f.file("setup.msi");
        let child = f.root.join("child");
        fs::create_dir(&child).unwrap();

        assert_eq!(
            resolve_secondary_resource_path(
                "../setup.msi", &child, None,
            ),
            Some(file),
        );
    }

    #[test]
    fn secondary_resource_expands_home_path() {
        let f = Fixture::new();
        let file = f.file("setup.msi");

        assert_eq!(
            resolve_secondary_resource_path(
                "~/setup.msi", &f.root, Some(&f.root),
            ),
            Some(file),
        );

        assert_eq!(
            resolve_secondary_resource_path(
                "~/setup.msi", &f.root, None,
            ),
            None,
        );
    }

    #[test]
    fn secondary_resource_does_not_append_exe() {
        let f = Fixture::new();
        f.file("game.exe");

        assert_eq!(
            resolve_secondary_resource_path(
                "./game", &f.root, None,
            ),
            None,
        );
    }

    #[test]
    fn secondary_resource_ignores_windows_paths() {
        let f = Fixture::new();
        fs::create_dir(f.root.join("C:")).unwrap();
        f.file("C:/setup.msi");

        for argument in [
            r"C:\setup.msi",
            "C:/setup.msi",
            r"\\server\share\setup.msi",
        ] {
            assert_eq!(
                resolve_secondary_resource_path(
                    argument, &f.root, None,
                ),
                None,
            );
        }
    }

    #[test]
    fn secondary_resource_rejects_missing_files_and_directories() {
        let f = Fixture::new();
        fs::create_dir(f.root.join("directory")).unwrap();

        for argument in ["./missing.msi", "./directory", "./"] {
            assert_eq!(
                resolve_secondary_resource_path(
                    argument, &f.root, None,
                ),
                None,
            );
        }
    }

    #[test]
    fn secondary_resource_canonicalizes_symlink() {
        let f = Fixture::new();
        let file = f.file("original.msi");

        std::os::unix::fs::symlink(
            &file, f.root.join("alias.msi"),
        ).unwrap();

        assert_eq!(
            resolve_secondary_resource_path(
                "./alias.msi", &f.root, None,
            ),
            Some(file),
        );
    }

    #[test]
    fn cli_secondary_resources_ignore_bare_names_and_preserve_arguments() {
        let f = Fixture::new();
        f.file("setup.msi");
        f.file("echo");
        let resource = f.file("data.bin");
        let resource_argument = resource.to_string_lossy().into_owned();

        let arguments = vec![
            String::from("setup.msi"),
            String::from("echo"),
            String::from("--help"),
            String::new(),
            resource_argument,
        ];

        let mut command = vec![
            f.root.join("missing-command")
                .to_string_lossy().into_owned(),
        ];
        command.extend(arguments.clone());

        let scanned = f.scan(command);

        assert!(!scanned.boolean_flag_indicating_primary_target_found);

        assert_eq!(
            scanned.vector_of_strings_representing_remaining_cli_arguments,
            arguments,
        );

        let discovered_resources =
            discover_secondary_resources_from_argument_collections(
                &scanned.vector_of_strings_representing_launcher_prefix_commands,
                &scanned.vector_of_strings_representing_remaining_cli_arguments,
                &f.root,
                Some(&f.root),
            );

        assert_eq!(
            discovered_resources
                .iter()
                .map(|discovered_resource| {
                    discovered_resource
                        .path_buf_representing_canonicalized_host_resource_file
                        .clone()
                })
                .collect::<Vec<PathBuf>>(),
            vec![resource],
        );

        assert!(
            scanned.vector_of_strings_representing_launcher_prefix_commands
                .is_empty()
        );
    }

    #[test]
    fn later_physical_file_cannot_replace_virtual_entry() {
        let f = Fixture::new();
        let resource = f.file("resource.txt");
        let entry = f.root.join("missing-command");

        let scanned = f.scan(vec![
            entry.to_string_lossy().into_owned(),
            resource.to_string_lossy().into_owned(),
        ]);

        assert_eq!(
            scanned.option_representing_primary_target_raw_input,
            Some(entry.to_string_lossy().into_owned()),
        );

        assert!(!scanned.boolean_flag_indicating_primary_target_found);

        assert!(
            scanned
                .option_representing_absolute_path_to_primary_target_executable
                .is_none()
        );

        assert!(
            scanned
                .vector_of_strings_representing_launcher_prefix_commands
                .is_empty()
        );

        assert_eq!(
            scanned.vector_of_strings_representing_remaining_cli_arguments,
            vec![resource.to_string_lossy().into_owned()],
        );

        let discovered_resources =
            discover_secondary_resources_from_argument_collections(
                &scanned.vector_of_strings_representing_launcher_prefix_commands,
                &scanned.vector_of_strings_representing_remaining_cli_arguments,
                &f.root,
                Some(&f.root),
            );

        assert_eq!(
            discovered_resources
                .iter()
                .map(|discovered_resource| {
                    discovered_resource
                        .path_buf_representing_canonicalized_host_resource_file
                        .clone()
                })
                .collect::<Vec<PathBuf>>(),
            vec![resource],
        );
    }

    #[test]
    fn structured_secondary_discovery_uses_final_desktop_prefix_indices() {
        let f = Fixture::new();
        let resource = f.file("launcher.exe");

        let mut scanned = f.scan(vec![
            f.root.join("missing-command")
                .to_string_lossy()
                .into_owned(),
        ]);

        scanned
            .vector_of_strings_representing_launcher_prefix_commands
            .push(String::from("./launcher.exe"));

        let mut target =
            disambiguate_target_intent_and_build_specification(
                scanned,
                PathBuf::from("/unused-test-runner/bin/wine"),
            );

        inject_virtual_desktop_prefix_if_configured_and_safe(
            &mut target,
            "1920x1080",
        );

        target.vector_of_discovered_secondary_resources =
            discover_secondary_resources_from_argument_collections(
                &target.vector_of_strings_representing_launcher_prefix_commands,
                &target.vector_of_strings_representing_remaining_cli_arguments,
                &f.root,
                Some(&f.root),
            );

        assert_eq!(
            target.vector_of_strings_representing_launcher_prefix_commands,
            vec![
                String::from("explorer"),
                String::from("/desktop=sandbox,1920x1080"),
                String::from("./launcher.exe"),
            ],
        );

        assert_eq!(
            target.vector_of_discovered_secondary_resources,
            vec![
                DiscoveredSecondaryResource {
                    secondary_resource_argument_origin_representing_argument_collection:
                        SecondaryResourceArgumentOrigin::LauncherPrefixArgument,
                    unsigned_integer_representing_argument_index_within_collection:
                        2,
                    string_representing_original_resource_argument:
                        String::from("./launcher.exe"),
                    path_buf_representing_canonicalized_host_resource_file:
                        resource,
                },
            ],
        );
    }

    #[test]
    fn structured_secondary_discovery_preserves_argument_origin_and_index() {
        let f = Fixture::new();
        let resource = f.file("resource.bin");

        let prefixes = vec![
            String::from("explorer"),
            String::from("/desktop=sandbox,1920x1080"),
            String::from("./resource.bin"),
        ];

        let arguments = vec![
            String::from("--input"),
            String::from("./resource.bin"),
            String::from("resource.bin"),
        ];

        let resources =
            discover_secondary_resources_from_argument_collections(
                &prefixes,
                &arguments,
                &f.root,
                Some(&f.root),
            );

        assert_eq!(resources.len(), 2);

        assert_eq!(
            resources[0],
            DiscoveredSecondaryResource {
                secondary_resource_argument_origin_representing_argument_collection:
                    SecondaryResourceArgumentOrigin::LauncherPrefixArgument,
                unsigned_integer_representing_argument_index_within_collection:
                    2,
                string_representing_original_resource_argument:
                    String::from("./resource.bin"),
                path_buf_representing_canonicalized_host_resource_file:
                    resource.clone(),
            },
        );

        assert_eq!(
            resources[1],
            DiscoveredSecondaryResource {
                secondary_resource_argument_origin_representing_argument_collection:
                    SecondaryResourceArgumentOrigin::RemainingExecutionArgument,
                unsigned_integer_representing_argument_index_within_collection:
                    1,
                string_representing_original_resource_argument:
                    String::from("./resource.bin"),
                path_buf_representing_canonicalized_host_resource_file:
                    resource,
            },
        );
    }

    #[test]
    fn structured_secondary_discovery_preserves_repeated_resource_occurrences() {
        let f = Fixture::new();
        let resource = f.file("resource.bin");

        let arguments = vec![
            String::from("./resource.bin"),
            String::from("--separator"),
            String::from("./resource.bin"),
        ];

        let resources =
            discover_secondary_resources_from_argument_collections(
                &[],
                &arguments,
                &f.root,
                None,
            );

        assert_eq!(resources.len(), 2);

        assert_eq!(
            resources[0]
                .unsigned_integer_representing_argument_index_within_collection,
            0,
        );

        assert_eq!(
            resources[1]
                .unsigned_integer_representing_argument_index_within_collection,
            2,
        );

        for discovered_resource in resources {
            assert_eq!(
                discovered_resource
                    .path_buf_representing_canonicalized_host_resource_file,
                resource,
            );
        }
    }

    #[test]
    fn structured_secondary_discovery_ignores_nonresource_arguments() {
        let f = Fixture::new();
        f.file("resource.bin");

        let arguments = vec![
            String::from("resource.bin"),
            String::from("--input"),
            String::from(""),
            String::from("./missing.bin"),
            String::from("C:/resource.bin"),
            String::from("./"),
        ];

        let resources =
            discover_secondary_resources_from_argument_collections(
                &[],
                &arguments,
                &f.root,
                None,
            );

        assert!(resources.is_empty());
    }

    #[test]
    fn first_physical_entry_remains_primary() {
        let f = Fixture::new();
        let patcher = f.file("patcher.exe");
        let game = f.file("game.exe");

        let scanned = f.scan(vec![
            patcher.to_string_lossy().into_owned(),
            game.to_string_lossy().into_owned(),
        ]);

        assert!(scanned.boolean_flag_indicating_primary_target_found);

        assert_eq!(
            scanned.option_representing_absolute_path_to_primary_target_executable,
            Some(patcher),
        );

        assert_eq!(
            scanned.vector_of_strings_representing_remaining_cli_arguments,
            vec![game.to_string_lossy().into_owned()],
        );

        assert!(
            scanned
                .vector_of_strings_representing_launcher_prefix_commands
                .is_empty()
        );
    }

    #[test]
    fn optional_engine_declaration_preserves_target_arguments() {
        let target = vec![
            String::from("cmd"),
            String::from("/c"),
            String::from("echo"),
            String::from("OK"),
        ];

        let (engine, remaining) =
            parse_target_executable_and_remaining_arguments_from_cli(&target);

        assert_eq!(engine, None);
        assert_eq!(remaining, target);

        for entry in ["wine", "wine64", "/opt/runner/bin/wine"] {
            let mut arguments = vec![entry.to_string()];
            arguments.extend(target.clone());

            let (engine, remaining) =
                parse_target_executable_and_remaining_arguments_from_cli(
                    &arguments,
                );

            assert_eq!(engine, Some(entry.to_string()));
            assert_eq!(remaining, target);
        }
    }

    #[test]
    fn single_argument_is_not_consumed_as_engine() {
        let arguments = vec![String::from("wine")];

        let (engine, remaining) =
            parse_target_executable_and_remaining_arguments_from_cli(
                &arguments,
            );

        assert_eq!(engine, None);
        assert_eq!(remaining, arguments);
    }
}
