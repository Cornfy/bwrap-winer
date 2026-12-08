use std::collections::HashMap;
use std::path::PathBuf;

/// 由 Cargo 包元数据提供的编译期版本标识。
pub const STRING_SLICE_REPRESENTING_COMPILED_PACKAGE_VERSION: &str =
    env!("CARGO_PKG_VERSION");

/// 沙箱内部专用于外部主目标程序零穿透执行的临时运行目录。
/// 由独立的 /tmp tmpfs 提供存储，不属于沙箱持久化数据。
pub const ABSOLUTE_PATH_TO_EPHEMERAL_RUNTIME_DIRECTORY_INSIDE_SANDBOX: &str =
    "/tmp/bwrap-winer/runtime";


// ==========================================
// 🎯 目标分类枚举 (Target Classification Enum)
// ==========================================

/// 目标执行类型的强类型分类枚举：完美对应物理探针扫描后的 4 种终局意图。
/// 彻底消除多个 Boolean 标志位可能导致的无效状态组合。
#[derive(Debug, PartialEq)]
pub enum TargetCategory {
    /// 1. Wine 内置多路复用工具（如 winecfg, regedit）
    /// 特征：在宿主磁盘上存在，且解引用终点等于 Wine 引擎实体。
    WineMulticallTool {
        string_representing_subcommand_name: String,
    },
    
    /// 2. Wine 纯虚拟命令（如 cmd, explorer）
    /// 特征：在宿主系统 PATH、CWD、引擎目录中均未找到任何物理实体。
    VirtualWineCommand {
        string_representing_command_name: String,
    },
    
    /// 3. 宿主机物理 Windows 程序（如 game.exe, patcher.exe）
    /// 特征：真实存在于宿主磁盘，且非 Linux ELF 二进制文件。
    PhysicalWindowsExecutable {
        path_buf_representing_host_absolute_path: PathBuf,
    },
    
    /// 4. 宿主机原生 Linux ELF 程序
    /// 特征：真实存在于宿主磁盘，读取魔数确认为 0x7f454c46。
    #[allow(dead_code)]
    HostLinuxExecutableBlock,
}


// ==========================================
// 🧱 核心结构体定义 (Core Data Structures)
// ==========================================

/// 次级资源对应的原始参数集合类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondaryResourceArgumentOrigin {
    LauncherPrefixArgument,
    RemainingExecutionArgument,
}

/// 已发现的次级物理资源及其对应的原始参数位置。
/// 资源发现阶段仅建立关联，不负责挂载授权或参数改写。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredSecondaryResource {
    pub secondary_resource_argument_origin_representing_argument_collection:
        SecondaryResourceArgumentOrigin,

    pub unsigned_integer_representing_argument_index_within_collection:
        usize,

    pub string_representing_original_resource_argument:
        String,

    pub path_buf_representing_canonicalized_host_resource_file:
        PathBuf,
}

/// 目标可执行文件及衍生状态的解析结果实体 (v0.3.0 升级版)。
/// 负责在“多参数物理探针扫描器”完成后，向后续管线传递所有必要信息。
pub struct TargetSpecification {
    #[allow(dead_code)]
    pub string_representing_raw_user_input_target: String,

    #[allow(dead_code)]
    pub option_representing_absolute_path_to_primary_target_executable: Option<PathBuf>,
    
    // 自动收集的前缀指令链 (如 ["explorer", "/desktop=1080p"])
    pub vector_of_strings_representing_launcher_prefix_commands: Vec<String>,
    
    // 完成参数结构调整后统一发现的次级物理资源及其参数位置。
    // 具体挂载权限与沙箱内部路径由后续执行规划阶段独立结算。
    pub vector_of_discovered_secondary_resources: Vec<DiscoveredSecondaryResource>,
    
    // 强类型意图结算分类
    pub target_category_enum_representing_execution_type: TargetCategory,
    
    // 剩余的目标执行参数
    pub vector_of_strings_representing_remaining_cli_arguments: Vec<String>,
}

/// 主目标程序在沙箱内部的统一执行规划。
/// 将宿主物理来源、沙箱执行参数和沙箱工作目录明确分离，
/// 避免挂载管线与最终执行构建器分别推导目标路径。
#[derive(Debug, PartialEq, Eq)]
pub struct PrimaryTargetExecutionPlan {
    /// 宿主机上主目标程序的原始绝对物理路径。
    /// Wine 虚拟命令及多路复用工具不具有独立的主目标物理文件。
    pub option_representing_host_absolute_path_to_primary_target_executable: Option<PathBuf>,

    /// 最终传递给 Wine 的沙箱内部主目标参数。
    /// 可以是沙箱内的物理程序路径，也可以是 Wine 虚拟命令。
    pub string_representing_primary_target_argument_inside_sandbox: String,

    /// Bubblewrap 在启动 Wine 前切换至的沙箱内部工作目录。
    pub path_buf_representing_working_directory_inside_sandbox: PathBuf,

    /// 主目标程序经过自动穿透安全授权后生成的挂载规格。
    /// 沙箱内部已有文件及非物理 Wine 命令不需要额外挂载。
    pub option_representing_automatic_mount_specification_for_primary_target: Option<MountSpecification>,
}

/// Wine 引擎的自动文件系统访问策略。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WineEngineAccessPolicy {
    /// 入口已由基础文件系统挂载覆盖。
    BaseFilesystem,
    /// 具有明确结构证据的独立 Runner。
    RunnerDirectory(PathBuf),
    /// 未识别布局，仅自动挂载执行入口。
    ExecutableOnly,
}

/// 已完成路径与访问策略结算的 Wine 引擎。
pub struct ResolvedWineEngine {
    pub path_buf_representing_canonicalized_wine_engine_executable: PathBuf,
    pub wine_engine_access_policy_representing_automatic_filesystem_authorization: WineEngineAccessPolicy,
}

/// 挂载规格的授权来源，用于明确区分不同文件系统访问授权。
/// 来源分类独立于挂载权限、失败处理及宿主目录创建策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountSpecificationOrigin {
    PrimaryTargetEphemeralRelocation,
    PrimaryTargetAutomaticPenetration,
    SecondaryResourceAutomaticPenetration,
    WineEngineAutomaticAccess,
    ExplicitWinePrefixAccess,
    UserExplicitReadWriteMount,
    UserExplicitReadOnlyMount,
    HostRuntimeIntegration,
}

/// 挂载描述规范实体：用于将所有沙箱内外的数据流映射完全管线化。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountSpecification {

    pub mount_specification_origin_representing_authorization_source:
        MountSpecificationOrigin,

    pub path_buf_representing_host_source: PathBuf,
    pub path_buf_representing_container_destination: PathBuf,
    pub boolean_flag_indicating_readonly: bool,
    pub boolean_flag_indicating_try_only: bool,
    pub boolean_flag_indicating_host_directory_creation_allowed: bool,
}


/// 根据最终挂载清单反向解析得到的宿主资源访问描述。
/// 此结构描述规划中的路径映射，不代表内核实际挂载状态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedContainerPathBacking {
    pub path_buf_representing_effective_host_source: PathBuf,

    pub boolean_flag_indicating_effective_mount_readonly: bool,

    /// None 表示来源于基础文件系统或持久化 HOME 映射。
    pub option_representing_effective_mount_authorization_origin:
        Option<MountSpecificationOrigin>,
}

/// 配置金字塔实体：在初始化时已将全局、用户、沙箱、环境变量 4 层配置
/// 按优先级从低到高进行覆盖合并，查询效率为 O(1)。
pub struct ConfigurationPyramid {
    // 私有字段，外部无法直接访问，保护了封装性
    hash_map_representing_merged_configuration_layers: HashMap<String, String>,
}

impl ConfigurationPyramid {
    /// 严格结算布尔型配置字段。
    /// 仅接受字符串 "0" 和 "1"，未配置时使用字段内置默认值。
    /// 显式空值及其他非法值均返回错误，不静默回退或改变授权。
    pub fn resolve_boolean_configuration_value(
        &self,
        string_slice_representing_variable_key: &str,
        boolean_flag_representing_hardcoded_default_value: bool,
    ) -> Result<bool, String> {
        let string_slice_representing_default_boolean_value =
            if boolean_flag_representing_hardcoded_default_value {
                "1"
            } else {
                "0"
            };

        let string_representing_resolved_boolean_configuration_value =
            self.resolve_configuration_value(
                string_slice_representing_variable_key,
                string_slice_representing_default_boolean_value,
            );

        match string_representing_resolved_boolean_configuration_value.as_str() {
            "1" => Ok(true),
            "0" => Ok(false),
            _ => Err(format!(
                "Invalid boolean configuration {}={:?}. Expected 0 (disabled) or 1 (enabled).",
                string_slice_representing_variable_key,
                string_representing_resolved_boolean_configuration_value,
            )),
        }
    }

    /// 统一结算自动文件系统穿透深度。
    /// 未配置或配置值无效时，采用最小自动访问授权。
    pub fn resolve_automatic_filesystem_penetration_depth(&self) -> usize {
        self.resolve_configuration_value("WINER_PENETRATE", "0")
            .parse::<usize>()
            .unwrap_or(0)
    }


    /// 构造函数：执行金字塔合并逻辑
    pub fn new(
        hash_map_representing_global_config: HashMap<String, String>,
        hash_map_representing_user_config: HashMap<String, String>,
        hash_map_representing_local_config: HashMap<String, String>,
    ) -> Self {
        let mut hash_map_representing_merged_configuration_layers = HashMap::new();

        // 优先级 4: 全局配置 (最低优先级)
        hash_map_representing_merged_configuration_layers.extend(hash_map_representing_global_config);
        // 优先级 3: 用户配置
        hash_map_representing_merged_configuration_layers.extend(hash_map_representing_user_config);
        // 优先级 2: 沙箱局部配置
        hash_map_representing_merged_configuration_layers.extend(hash_map_representing_local_config);

        // 优先级 1: 环境变量 (最高优先级)
        for (string_representing_env_key, string_representing_env_value) in std::env::vars() {
            if string_representing_env_key.starts_with("WINER_") || string_representing_env_key == "WINEPREFIX" {
                hash_map_representing_merged_configuration_layers.insert(string_representing_env_key, string_representing_env_value);
            }
        }

        ConfigurationPyramid { hash_map_representing_merged_configuration_layers }
    }

    /// O(1) 极速查询，并统一在此处处理波浪号展开
    pub fn resolve_configuration_value(&self, string_slice_representing_variable_key: &str, string_slice_representing_hardcoded_default_value: &str) -> String {
        let string_representing_raw_configuration_value = self.hash_map_representing_merged_configuration_layers
            .get(string_slice_representing_variable_key)
            .cloned()
            .unwrap_or_else(|| string_slice_representing_hardcoded_default_value.to_string());
            
        crate::file_system_utilities::expand_tilde_in_configuration_value(string_representing_raw_configuration_value)
    }

    /// 暴露所有需要注入到沙箱内部的环境变量键名
    pub fn get_all_configuration_keys(&self) -> Vec<String> {
        self.hash_map_representing_merged_configuration_layers.keys().cloned().collect()
    }
}

/// 沙箱运行时环境上下文实体：在各个管线阶段流转的不可变静态数据聚合。
pub struct SandboxContext {
    #[allow(dead_code)]
    pub string_representing_derived_sandbox_identifier: String,
    pub path_buf_representing_host_home_directory: PathBuf,
    pub string_representing_host_username: String,
    pub path_buf_representing_sandbox_home_directory: PathBuf,

    // 💡 强类型化所有容器隔离与运行开关
    pub boolean_flag_indicating_network_enabled: bool,
    pub boolean_flag_indicating_pid_sharing_enabled: bool,
    pub boolean_flag_indicating_ipc_sharing_enabled: bool,
    pub boolean_flag_indicating_full_device_passthrough_enabled: bool,
    pub boolean_flag_indicating_gamemode_enabled: bool,

    pub configuration_pyramid_representing_all_layers: ConfigurationPyramid,
}

impl SandboxContext {
    /// 确保沙箱持久化目录及宿主 Home 投影基座在执行任何挂载前必定存在。
    pub fn ensure_sandbox_root_and_home_directories_exist(&self) {
        if let Err(error_representing_failed_directory_creation) = std::fs::create_dir_all(&self.path_buf_representing_sandbox_home_directory) {
            eprintln!("[bwrap-winer] CRITICAL ERROR: Failed to create sandbox persistence directory: {:?}", error_representing_failed_directory_creation);
            std::process::exit(1);
        }
    }
}


#[cfg(test)]
mod automatic_filesystem_penetration_depth_tests {
    use super::*;

    fn resolve_depth(configured_value: Option<&str>) -> usize {
        let mut configuration = std::collections::HashMap::new();

        if let Some(value) = configured_value {
            configuration.insert(
                String::from("WINER_PENETRATE"),
                value.to_string(),
            );
        }

        let pyramid = ConfigurationPyramid {
            hash_map_representing_merged_configuration_layers: configuration,
        };

        pyramid.resolve_automatic_filesystem_penetration_depth()
    }

    #[test]
    fn missing_configuration_defaults_to_zero() {
        assert_eq!(resolve_depth(None), 0);
    }

    #[test]
    fn explicit_zero_is_preserved() {
        assert_eq!(resolve_depth(Some("0")), 0);
    }

    #[test]
    fn explicit_one_is_preserved() {
        assert_eq!(resolve_depth(Some("1")), 1);
    }

    #[test]
    fn explicit_positive_depth_is_preserved() {
        assert_eq!(resolve_depth(Some("3")), 3);
    }

    #[test]
    fn empty_configuration_defaults_to_zero() {
        assert_eq!(resolve_depth(Some("")), 0);
    }

    #[test]
    fn invalid_configuration_defaults_to_zero() {
        assert_eq!(resolve_depth(Some("invalid")), 0);
    }

    #[test]
    fn negative_configuration_defaults_to_zero() {
        assert_eq!(resolve_depth(Some("-1")), 0);
    }

    #[test]
    fn overflowing_configuration_defaults_to_zero() {
        assert_eq!(
            resolve_depth(Some("999999999999999999999999999999999999999")),
            0,
        );
    }
}


#[cfg(test)]
mod strict_boolean_configuration_tests {
    use super::*;

    const CONFIGURATION_KEY: &str = "WINER_TEST_BOOLEAN";

    fn create_configuration_pyramid_with_optional_boolean_value(
        option_representing_configured_boolean_value: Option<&str>,
    ) -> ConfigurationPyramid {
        let mut hash_map_representing_merged_configuration_layers =
            HashMap::new();

        if let Some(string_slice_representing_configured_boolean_value) =
            option_representing_configured_boolean_value
        {
            hash_map_representing_merged_configuration_layers.insert(
                CONFIGURATION_KEY.to_owned(),
                string_slice_representing_configured_boolean_value.to_owned(),
            );
        }

        ConfigurationPyramid {
            hash_map_representing_merged_configuration_layers,
        }
    }

    #[test]
    fn missing_boolean_configuration_uses_enabled_default() {
        let configuration_pyramid =
            create_configuration_pyramid_with_optional_boolean_value(None);

        assert_eq!(
            configuration_pyramid.resolve_boolean_configuration_value(
                CONFIGURATION_KEY,
                true,
            ),
            Ok(true),
        );
    }

    #[test]
    fn missing_boolean_configuration_uses_disabled_default() {
        let configuration_pyramid =
            create_configuration_pyramid_with_optional_boolean_value(None);

        assert_eq!(
            configuration_pyramid.resolve_boolean_configuration_value(
                CONFIGURATION_KEY,
                false,
            ),
            Ok(false),
        );
    }

    #[test]
    fn explicit_one_overrides_disabled_default() {
        let configuration_pyramid =
            create_configuration_pyramid_with_optional_boolean_value(Some("1"));

        assert_eq!(
            configuration_pyramid.resolve_boolean_configuration_value(
                CONFIGURATION_KEY,
                false,
            ),
            Ok(true),
        );
    }

    #[test]
    fn explicit_zero_overrides_enabled_default() {
        let configuration_pyramid =
            create_configuration_pyramid_with_optional_boolean_value(Some("0"));

        assert_eq!(
            configuration_pyramid.resolve_boolean_configuration_value(
                CONFIGURATION_KEY,
                true,
            ),
            Ok(false),
        );
    }

    #[test]
    fn explicit_empty_boolean_value_is_rejected() {
        let configuration_pyramid =
            create_configuration_pyramid_with_optional_boolean_value(Some(""));

        for boolean_flag_representing_default_value in [true, false] {
            assert!(
                configuration_pyramid.resolve_boolean_configuration_value(
                    CONFIGURATION_KEY,
                    boolean_flag_representing_default_value,
                ).is_err()
            );
        }
    }

    #[test]
    fn textual_boolean_aliases_are_rejected() {
        for string_slice_representing_invalid_boolean_value in [
            "true", "false", "TRUE", "FALSE",
            "True", "False", "yes", "no",
            "on", "off", "enabled", "disabled",
        ] {
            let configuration_pyramid =
                create_configuration_pyramid_with_optional_boolean_value(
                    Some(string_slice_representing_invalid_boolean_value),
                );

            for boolean_flag_representing_default_value in [true, false] {
                assert!(
                    configuration_pyramid.resolve_boolean_configuration_value(
                        CONFIGURATION_KEY,
                        boolean_flag_representing_default_value,
                    ).is_err(),
                    "Unexpectedly accepted {:?}",
                    string_slice_representing_invalid_boolean_value,
                );
            }
        }
    }

    #[test]
    fn noncanonical_numeric_boolean_values_are_rejected() {
        for string_slice_representing_invalid_boolean_value in [
            "2", "-1", "+1", "00", "01", "10",
            "1.0", "0.0", "999",
        ] {
            let configuration_pyramid =
                create_configuration_pyramid_with_optional_boolean_value(
                    Some(string_slice_representing_invalid_boolean_value),
                );

            assert!(
                configuration_pyramid.resolve_boolean_configuration_value(
                    CONFIGURATION_KEY,
                    true,
                ).is_err()
            );
        }
    }

    #[test]
    fn boolean_values_with_surrounding_whitespace_are_rejected() {
        for string_slice_representing_invalid_boolean_value in [
            " ", " 0", "0 ", " 1", "1 ", "\t1", "0\n",
        ] {
            let configuration_pyramid =
                create_configuration_pyramid_with_optional_boolean_value(
                    Some(string_slice_representing_invalid_boolean_value),
                );

            assert!(
                configuration_pyramid.resolve_boolean_configuration_value(
                    CONFIGURATION_KEY,
                    false,
                ).is_err()
            );
        }
    }

    #[test]
    fn arbitrary_boolean_configuration_values_are_rejected() {
        let configuration_pyramid =
            create_configuration_pyramid_with_optional_boolean_value(
                Some("invalid"),
            );

        assert!(
            configuration_pyramid.resolve_boolean_configuration_value(
                CONFIGURATION_KEY,
                true,
            ).is_err()
        );
    }

    #[test]
    fn boolean_configuration_error_identifies_key_and_value() {
        let configuration_pyramid =
            create_configuration_pyramid_with_optional_boolean_value(
                Some("false"),
            );

        let string_representing_configuration_error =
            configuration_pyramid.resolve_boolean_configuration_value(
                CONFIGURATION_KEY,
                true,
            ).unwrap_err();

        assert!(string_representing_configuration_error.contains(CONFIGURATION_KEY));
        assert!(string_representing_configuration_error.contains("\"false\""));
        assert!(string_representing_configuration_error.contains("0 (disabled)"));
        assert!(string_representing_configuration_error.contains("1 (enabled)"));
    }
}
