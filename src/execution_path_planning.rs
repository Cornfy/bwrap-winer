use crate::core_data_structures::MountSpecificationOrigin;
use crate::core_data_structures::{
    ABSOLUTE_PATH_TO_EPHEMERAL_RUNTIME_DIRECTORY_INSIDE_SANDBOX, MountSpecification,
};

use crate::sandbox_mount_pipeline::resolve_automatic_resource_mount;
use std::path::Path;

use crate::core_data_structures::{
    PrimaryTargetExecutionPlan, SandboxContext, TargetCategory, TargetSpecification,
};

use crate::file_system_utilities::fs_absolute_path_secure;

/// 为外部物理主目标建立独立临时运行空间。
/// 仅将主目标文件以只读方式重定位至临时运行目录，
/// 不自动暴露其宿主来源目录及同级文件。
fn build_ephemeral_execution_plan_for_external_physical_primary_target(
    path_slice_representing_host_absolute_path_to_primary_target_executable: &Path,
) -> PrimaryTargetExecutionPlan {
    let path_buf_representing_ephemeral_runtime_directory_inside_sandbox =
        Path::new(ABSOLUTE_PATH_TO_EPHEMERAL_RUNTIME_DIRECTORY_INSIDE_SANDBOX).to_path_buf();

    let os_str_representing_primary_target_filename =
        path_slice_representing_host_absolute_path_to_primary_target_executable
            .file_name()
            .unwrap_or_else(|| {
                eprintln!(
                    "[bwrap-winer] CRITICAL ERROR: Physical primary target has no valid filename."
                );
                std::process::exit(1);
            });

    let path_buf_representing_relocated_primary_target_inside_sandbox =
        path_buf_representing_ephemeral_runtime_directory_inside_sandbox
            .join(os_str_representing_primary_target_filename);

    PrimaryTargetExecutionPlan {
        option_representing_host_absolute_path_to_primary_target_executable: Some(
            path_slice_representing_host_absolute_path_to_primary_target_executable.to_path_buf(),
        ),

        string_representing_primary_target_argument_inside_sandbox:
            path_buf_representing_relocated_primary_target_inside_sandbox
                .to_string_lossy()
                .into_owned(),

        path_buf_representing_working_directory_inside_sandbox:
            path_buf_representing_ephemeral_runtime_directory_inside_sandbox,

        option_representing_automatic_mount_specification_for_primary_target: Some(
            MountSpecification {
                mount_specification_origin_representing_authorization_source:
                    MountSpecificationOrigin::PrimaryTargetEphemeralRelocation,

                path_buf_representing_host_source:
                    path_slice_representing_host_absolute_path_to_primary_target_executable
                        .to_path_buf(),

                path_buf_representing_container_destination:
                    path_buf_representing_relocated_primary_target_inside_sandbox,

                boolean_flag_indicating_readonly: true,
                boolean_flag_indicating_try_only: false,
                boolean_flag_indicating_host_directory_creation_allowed: false,
            },
        ),
    }
}

/// 根据已经完成的目标分类与配置结算，生成统一主目标执行规划。
pub fn resolve_primary_target_execution_plan(
    sandbox_context_representing_runtime_environment: &SandboxContext,
    target_specification_representing_validated_execution: &TargetSpecification,
) -> PrimaryTargetExecutionPlan {
    let unsigned_integer_representing_automatic_filesystem_penetration_depth =
        sandbox_context_representing_runtime_environment
            .configuration_pyramid_representing_all_layers
            .resolve_automatic_filesystem_penetration_depth();

    build_primary_target_execution_plan_with_resolved_penetration_depth(
        sandbox_context_representing_runtime_environment,
        target_specification_representing_validated_execution,
        unsigned_integer_representing_automatic_filesystem_penetration_depth,
    )
}

/// 消费已经结算的穿透深度，统一规划主目标挂载授权及沙箱执行路径。
fn build_primary_target_execution_plan_with_resolved_penetration_depth(
    sandbox_context_representing_runtime_environment: &SandboxContext,
    target_specification_representing_validated_execution: &TargetSpecification,
    unsigned_integer_representing_automatic_filesystem_penetration_depth: usize,
) -> PrimaryTargetExecutionPlan {
    let path_buf_representing_canonicalized_physical_sandbox_home_directory = fs_absolute_path_secure(
        &sandbox_context_representing_runtime_environment
            .path_buf_representing_sandbox_home_directory,
    );

    let path_slice_representing_virtual_home_directory_inside_sandbox =
        sandbox_context_representing_runtime_environment
            .path_buf_representing_host_home_directory
            .as_path();

    match &target_specification_representing_validated_execution
        .target_category_enum_representing_execution_type
    {
        TargetCategory::PhysicalWindowsExecutable {
            path_buf_representing_host_absolute_path,
        } => {
            let path_buf_representing_canonicalized_host_primary_target =
                fs_absolute_path_secure(path_buf_representing_host_absolute_path);

            let path_buf_representing_primary_target_inside_sandbox =
                if let Ok(path_slice_representing_relative_subpath) =
                    path_buf_representing_canonicalized_host_primary_target
                        .strip_prefix(&path_buf_representing_canonicalized_physical_sandbox_home_directory)
                {
                    path_slice_representing_virtual_home_directory_inside_sandbox
                        .join(path_slice_representing_relative_subpath)
                } else {
                    path_buf_representing_canonicalized_host_primary_target.clone()
                };

            let path_buf_representing_working_directory_inside_sandbox =
                path_buf_representing_primary_target_inside_sandbox
                    .parent()
                    .unwrap_or(path_slice_representing_virtual_home_directory_inside_sandbox)
                    .to_path_buf();

            // 零穿透模式仅重定位沙箱外部的物理主目标。
            // 沙箱内部已有程序继续使用持久化 HOME 投影。
            if unsigned_integer_representing_automatic_filesystem_penetration_depth == 0
                && !path_buf_representing_canonicalized_host_primary_target
                    .starts_with(&path_buf_representing_canonicalized_physical_sandbox_home_directory)
            {
                return build_ephemeral_execution_plan_for_external_physical_primary_target(
                    &path_buf_representing_canonicalized_host_primary_target,
                );
            }

            let path_buf_representing_canonicalized_host_home_directory = fs_absolute_path_secure(
                path_slice_representing_virtual_home_directory_inside_sandbox,
            );

            let option_representing_automatic_mount_specification_for_primary_target =
                resolve_automatic_resource_mount(
                    &path_buf_representing_canonicalized_host_primary_target,
                    unsigned_integer_representing_automatic_filesystem_penetration_depth,
                    &path_buf_representing_canonicalized_host_home_directory,
                    &path_buf_representing_canonicalized_physical_sandbox_home_directory,
                    false,
                    MountSpecificationOrigin::PrimaryTargetAutomaticPenetration,
                );

            PrimaryTargetExecutionPlan {
                option_representing_host_absolute_path_to_primary_target_executable: Some(
                    path_buf_representing_canonicalized_host_primary_target,
                ),

                string_representing_primary_target_argument_inside_sandbox:
                    path_buf_representing_primary_target_inside_sandbox
                        .to_string_lossy()
                        .into_owned(),

                path_buf_representing_working_directory_inside_sandbox,

                option_representing_automatic_mount_specification_for_primary_target,
            }
        }

        TargetCategory::WineMulticallTool {
            string_representing_subcommand_name,
        } => build_execution_plan_for_nonphysical_primary_target(
            string_representing_subcommand_name,
            path_slice_representing_virtual_home_directory_inside_sandbox,
        ),

        TargetCategory::VirtualWineCommand {
            string_representing_command_name,
        } => build_execution_plan_for_nonphysical_primary_target(
            string_representing_command_name,
            path_slice_representing_virtual_home_directory_inside_sandbox,
        ),

        TargetCategory::HostLinuxExecutableBlock => {
            eprintln!(
                "[bwrap-winer] SECURITY BLOCK: Native Linux executable cannot be used as a Wine execution target."
            );
            std::process::exit(1);
        }
    }
}

/// Wine 虚拟命令及多路复用工具不需要主目标物理文件投影。
fn build_execution_plan_for_nonphysical_primary_target(
    string_slice_representing_primary_target_argument: &str,
    path_slice_representing_virtual_home_directory_inside_sandbox: &Path,
) -> PrimaryTargetExecutionPlan {
    PrimaryTargetExecutionPlan {
        option_representing_automatic_mount_specification_for_primary_target: None,

        option_representing_host_absolute_path_to_primary_target_executable: None,

        string_representing_primary_target_argument_inside_sandbox:
            string_slice_representing_primary_target_argument.to_string(),

        path_buf_representing_working_directory_inside_sandbox:
            path_slice_representing_virtual_home_directory_inside_sandbox.to_path_buf(),
    }
}


/// 根据最终挂载执行顺序反向解析容器路径的宿主来源。
/// 后执行的祖先挂载可能覆盖先前的子级挂载。
/// 此函数仅建立词法路径映射，不模拟内核符号链接解析。
pub(crate) fn resolve_effective_container_path_backing(
    path_slice_representing_container_path: &Path,
    path_slice_representing_canonicalized_physical_sandbox_home_directory: &Path,
    path_slice_representing_virtual_home_directory_inside_sandbox: &Path,
    slice_of_verified_mount_specifications: &[MountSpecification],
) -> Option<crate::core_data_structures::ResolvedContainerPathBacking> {
    use crate::core_data_structures::ResolvedContainerPathBacking;

    if !path_slice_representing_container_path.is_absolute() {
        return None;
    }

    for mount_specification_representing_candidate_effective_path_mapping in
        slice_of_verified_mount_specifications.iter().rev()
    {
        let Ok(path_slice_representing_relative_subpath) =
            path_slice_representing_container_path.strip_prefix(
                &mount_specification_representing_candidate_effective_path_mapping
                    .path_buf_representing_container_destination,
            )
        else {
            continue;
        };

        let path_buf_representing_effective_host_source =
            if path_slice_representing_relative_subpath
                .as_os_str()
                .is_empty()
            {
                mount_specification_representing_candidate_effective_path_mapping
                    .path_buf_representing_host_source
                    .clone()
            } else {
                // 文件级挂载不能为其子路径提供目录映射。
                // 一旦命中覆盖层，不允许继续回退到较早的挂载。
                if !mount_specification_representing_candidate_effective_path_mapping
                    .path_buf_representing_host_source
                    .is_dir()
                {
                    return None;
                }

                mount_specification_representing_candidate_effective_path_mapping
                    .path_buf_representing_host_source
                    .join(path_slice_representing_relative_subpath)
            };

        return Some(ResolvedContainerPathBacking {
            path_buf_representing_effective_host_source,

            boolean_flag_indicating_effective_mount_readonly:
                mount_specification_representing_candidate_effective_path_mapping.boolean_flag_indicating_readonly,

            option_representing_effective_mount_authorization_origin:
                Some(
                    mount_specification_representing_candidate_effective_path_mapping
                        .mount_specification_origin_representing_authorization_source,
                ),
        });
    }

    // 持久化 HOME 在普通挂载清单之前建立。
    if let Ok(path_slice_representing_relative_subpath) =
        path_slice_representing_container_path.strip_prefix(
            path_slice_representing_virtual_home_directory_inside_sandbox,
        )
    {
        return Some(ResolvedContainerPathBacking {
            path_buf_representing_effective_host_source:
                path_slice_representing_canonicalized_physical_sandbox_home_directory
                    .join(path_slice_representing_relative_subpath),

            boolean_flag_indicating_effective_mount_readonly: false,

            option_representing_effective_mount_authorization_origin: None,
        });
    }

    // 与当前 Bubblewrap 基础只读挂载集合保持一致。
    let array_of_base_readonly_filesystem_paths = [
        "/usr", "/etc", "/sys", "/proc",
        "/bin", "/sbin", "/lib", "/lib64",
    ];

    for string_slice_representing_base_filesystem_path in
        array_of_base_readonly_filesystem_paths
    {
        let path_slice_representing_base_filesystem_path =
            Path::new(string_slice_representing_base_filesystem_path);

        if path_slice_representing_base_filesystem_path.exists()
            && path_slice_representing_container_path
                .starts_with(path_slice_representing_base_filesystem_path)
        {
            return Some(ResolvedContainerPathBacking {
                path_buf_representing_effective_host_source:
                    path_slice_representing_container_path.to_path_buf(),

                boolean_flag_indicating_effective_mount_readonly: true,

                option_representing_effective_mount_authorization_origin:
                    None,
            });
        }
    }

    // tmpfs、未映射目录及动态设备节点不具有此处可推导的宿主来源。
    None
}


/// 验证必要执行资源的最终宿主来源及挂载权限。
/// 此检查基于规划中的挂载覆盖关系，不代表内核实际访问权限。
fn validate_required_container_path_backing(
    string_slice_representing_resource_description: &str,
    path_slice_representing_expected_host_source: &Path,
    path_slice_representing_container_path: &Path,
    option_representing_required_readonly_state: Option<bool>,
    path_slice_representing_canonicalized_physical_sandbox_home_directory: &Path,
    path_slice_representing_virtual_home_directory_inside_sandbox: &Path,
    slice_of_verified_mount_specifications: &[MountSpecification],
) -> Result<(), String> {
    let resolved_container_path_backing_representing_effective_host_mapping = resolve_effective_container_path_backing(
        path_slice_representing_container_path,
        path_slice_representing_canonicalized_physical_sandbox_home_directory,
        path_slice_representing_virtual_home_directory_inside_sandbox,
        slice_of_verified_mount_specifications,
    )
    .ok_or_else(|| {
        format!(
            "{} has no effective host backing at {:?}",
            string_slice_representing_resource_description,
            path_slice_representing_container_path,
        )
    })?;

    if resolved_container_path_backing_representing_effective_host_mapping.path_buf_representing_effective_host_source
        != path_slice_representing_expected_host_source
    {
        return Err(format!(
            "{} host source mismatch at {:?}. Expected: {:?}. Effective: {:?}. Authorization source: {:?}",
            string_slice_representing_resource_description,
            path_slice_representing_container_path,
            path_slice_representing_expected_host_source,
            resolved_container_path_backing_representing_effective_host_mapping.path_buf_representing_effective_host_source,
            resolved_container_path_backing_representing_effective_host_mapping.option_representing_effective_mount_authorization_origin,
        ));
    }

    if let Some(boolean_flag_representing_required_readonly_state) =
        option_representing_required_readonly_state
    {
        if resolved_container_path_backing_representing_effective_host_mapping.boolean_flag_indicating_effective_mount_readonly
            != boolean_flag_representing_required_readonly_state
        {
            return Err(format!(
                "{} mount permission mismatch at {:?}. Expected readonly: {}. Effective readonly: {}",
                string_slice_representing_resource_description,
                path_slice_representing_container_path,
                boolean_flag_representing_required_readonly_state,
                resolved_container_path_backing_representing_effective_host_mapping.boolean_flag_indicating_effective_mount_readonly,
            ));
        }
    }

    Ok(())
}

/// 验证必要目录本身及其内部所有显式挂载边界。
/// 允许来源及权限保持一致的冗余映射。
fn validate_required_directory_mount_consistency(
    string_slice_representing_resource_description: &str,
    path_slice_representing_expected_host_directory: &Path,
    path_slice_representing_container_directory: &Path,
    boolean_flag_representing_required_readonly_state: bool,
    path_slice_representing_canonicalized_physical_sandbox_home_directory: &Path,
    path_slice_representing_virtual_home_directory_inside_sandbox: &Path,
    slice_of_verified_mount_specifications: &[MountSpecification],
) -> Result<(), String> {
    validate_required_container_path_backing(
        string_slice_representing_resource_description,
        path_slice_representing_expected_host_directory,
        path_slice_representing_container_directory,
        Some(boolean_flag_representing_required_readonly_state),
        path_slice_representing_canonicalized_physical_sandbox_home_directory,
        path_slice_representing_virtual_home_directory_inside_sandbox,
        slice_of_verified_mount_specifications,
    )?;

    for mount_specification_representing_candidate_directory_overlay in slice_of_verified_mount_specifications {
        let path_buf_representing_container_mount_destination =
            &mount_specification_representing_candidate_directory_overlay.path_buf_representing_container_destination;

        let Ok(path_slice_representing_relative_subpath_within_required_directory) =
            path_buf_representing_container_mount_destination.strip_prefix(
                path_slice_representing_container_directory,
            )
        else {
            continue;
        };

        if path_slice_representing_relative_subpath_within_required_directory.as_os_str().is_empty() {
            continue;
        }

        let path_buf_representing_expected_host_source_for_nested_mount =
            path_slice_representing_expected_host_directory
                .join(path_slice_representing_relative_subpath_within_required_directory);

        validate_required_container_path_backing(
            string_slice_representing_resource_description,
            &path_buf_representing_expected_host_source_for_nested_mount,
            path_buf_representing_container_mount_destination,
            Some(boolean_flag_representing_required_readonly_state),
            path_slice_representing_canonicalized_physical_sandbox_home_directory,
            path_slice_representing_virtual_home_directory_inside_sandbox,
            slice_of_verified_mount_specifications,
        )?;
    }

    Ok(())
}

/// 在最终挂载清单确定后验证必要执行资源的一致性。
pub fn validate_required_execution_resource_consistency(
    sandbox_context_representing_runtime_environment: &SandboxContext,
    primary_target_execution_plan_representing_resolved_sandbox_paths:
        &PrimaryTargetExecutionPlan,
    resolved_wine_engine_representing_selected_execution_engine: &crate::core_data_structures::ResolvedWineEngine,
    slice_of_verified_mount_specifications: &[MountSpecification],
) -> Result<(), String> {
    use crate::core_data_structures::WineEngineAccessPolicy;

    let path_buf_representing_canonicalized_physical_sandbox_home_directory = fs_absolute_path_secure(
        &sandbox_context_representing_runtime_environment
            .path_buf_representing_sandbox_home_directory,
    );

    let path_buf_representing_virtual_home_directory_inside_sandbox =
        &sandbox_context_representing_runtime_environment
            .path_buf_representing_host_home_directory;

    // 物理主目标必须继续指向原始宿主执行文件。
    if let Some(path_buf_representing_expected_host_primary_target_executable) =
        &primary_target_execution_plan_representing_resolved_sandbox_paths
            .option_representing_host_absolute_path_to_primary_target_executable
    {
        let option_representing_required_primary_target_readonly_state =
            primary_target_execution_plan_representing_resolved_sandbox_paths
                .option_representing_automatic_mount_specification_for_primary_target
                .as_ref()
                .and_then(|mount_specification_representing_primary_target_automatic_mount| {
                    if mount_specification_representing_primary_target_automatic_mount
                        .mount_specification_origin_representing_authorization_source
                        == MountSpecificationOrigin::PrimaryTargetEphemeralRelocation
                    {
                        Some(true)
                    } else {
                        None
                    }
                });

        validate_required_container_path_backing(
            "Physical primary target",
            path_buf_representing_expected_host_primary_target_executable,
            Path::new(
                &primary_target_execution_plan_representing_resolved_sandbox_paths
                    .string_representing_primary_target_argument_inside_sandbox,
            ),
            option_representing_required_primary_target_readonly_state,
            &path_buf_representing_canonicalized_physical_sandbox_home_directory,
            path_buf_representing_virtual_home_directory_inside_sandbox,
            slice_of_verified_mount_specifications,
        )?;
    }

    // Wine 引擎入口必须保持原始来源及只读访问语义。
    validate_required_container_path_backing(
        "Wine engine executable",
        &resolved_wine_engine_representing_selected_execution_engine.path_buf_representing_canonicalized_wine_engine_executable,
        &resolved_wine_engine_representing_selected_execution_engine.path_buf_representing_canonicalized_wine_engine_executable,
        Some(true),
        &path_buf_representing_canonicalized_physical_sandbox_home_directory,
        path_buf_representing_virtual_home_directory_inside_sandbox,
        slice_of_verified_mount_specifications,
    )?;

    // 已识别的独立 Runner 作为完整只读运行环境进行保护。
    if let WineEngineAccessPolicy::RunnerDirectory(path_buf_representing_authorized_wine_runner_root_directory) =
        &resolved_wine_engine_representing_selected_execution_engine.wine_engine_access_policy_representing_automatic_filesystem_authorization
    {
        validate_required_directory_mount_consistency(
            "Wine Runner directory",
            path_buf_representing_authorized_wine_runner_root_directory,
            path_buf_representing_authorized_wine_runner_root_directory,
            true,
            &path_buf_representing_canonicalized_physical_sandbox_home_directory,
            path_buf_representing_virtual_home_directory_inside_sandbox,
            slice_of_verified_mount_specifications,
        )?;
    }

    // WINEPREFIX 必须维持持久化来源及可写访问语义。
    let string_representing_configured_wine_prefix =
        sandbox_context_representing_runtime_environment
            .configuration_pyramid_representing_all_layers
            .resolve_configuration_value("WINEPREFIX", "");

    let path_buf_representing_expected_host_wine_prefix_directory =
        if string_representing_configured_wine_prefix.is_empty() {
            path_buf_representing_canonicalized_physical_sandbox_home_directory.join(".wine")
        } else {
            fs_absolute_path_secure(Path::new(&string_representing_configured_wine_prefix))
        };

    let path_buf_representing_wine_prefix_directory_inside_sandbox =
        if let Ok(path_slice_representing_wine_prefix_subpath_within_physical_sandbox_home) =
            path_buf_representing_expected_host_wine_prefix_directory.strip_prefix(&path_buf_representing_canonicalized_physical_sandbox_home_directory)
        {
            path_buf_representing_virtual_home_directory_inside_sandbox.join(path_slice_representing_wine_prefix_subpath_within_physical_sandbox_home)
        } else {
            path_buf_representing_expected_host_wine_prefix_directory.clone()
        };

    validate_required_directory_mount_consistency(
        "WINEPREFIX",
        &path_buf_representing_expected_host_wine_prefix_directory,
        &path_buf_representing_wine_prefix_directory_inside_sandbox,
        false,
        &path_buf_representing_canonicalized_physical_sandbox_home_directory,
        path_buf_representing_virtual_home_directory_inside_sandbox,
        slice_of_verified_mount_specifications,
    )?;

    Ok(())
}


/// 根据最终挂载清单寻找次级资源的有效沙箱访问路径。
/// 所有正向投影候选路径均须通过反向来源一致性验证。
fn resolve_secondary_resource_path_inside_sandbox(
    path_slice_representing_canonicalized_host_resource_file: &Path,
    path_slice_representing_canonicalized_physical_sandbox_home_directory: &Path,
    path_slice_representing_virtual_home_directory_inside_sandbox: &Path,
    slice_of_verified_mount_specifications: &[MountSpecification],
) -> Option<std::path::PathBuf> {
    let determine_if_candidate_path_preserves_original_resource =
        |path_slice_representing_candidate_resource_path_inside_sandbox: &Path| {
            resolve_effective_container_path_backing(
                path_slice_representing_candidate_resource_path_inside_sandbox,
                path_slice_representing_canonicalized_physical_sandbox_home_directory,
                path_slice_representing_virtual_home_directory_inside_sandbox,
                slice_of_verified_mount_specifications,
            )
            .is_some_and(|resolved_container_path_backing_representing_effective_host_mapping| {
                resolved_container_path_backing_representing_effective_host_mapping
                    .path_buf_representing_effective_host_source
                    == path_slice_representing_canonicalized_host_resource_file
            })
        };

    // 优先保留持久化 HOME 中资源的自然访问路径。
    if let Ok(path_slice_representing_relative_resource_subpath) =
        path_slice_representing_canonicalized_host_resource_file
            .strip_prefix(
                path_slice_representing_canonicalized_physical_sandbox_home_directory,
            )
    {
        let path_buf_representing_candidate_resource_path_inside_sandbox =
            path_slice_representing_virtual_home_directory_inside_sandbox
                .join(path_slice_representing_relative_resource_subpath);

        if determine_if_candidate_path_preserves_original_resource(
            &path_buf_representing_candidate_resource_path_inside_sandbox,
        ) {
            return Some(path_buf_representing_candidate_resource_path_inside_sandbox);
        }
    }

    // 优先保留资源原始绝对路径，减少不必要的参数路径变化。
    if determine_if_candidate_path_preserves_original_resource(
        path_slice_representing_canonicalized_host_resource_file,
    ) {
        return Some(
            path_slice_representing_canonicalized_host_resource_file
                .to_path_buf(),
        );
    }

    // 原始路径不可用时，从所有已验证挂载中寻找其他有效映射。
    for mount_specification_representing_candidate_secondary_resource_mapping in
        slice_of_verified_mount_specifications.iter().rev()
    {
        let path_buf_representing_host_mount_source =
            &mount_specification_representing_candidate_secondary_resource_mapping.path_buf_representing_host_source;

        let path_buf_representing_container_mount_destination =
            &mount_specification_representing_candidate_secondary_resource_mapping.path_buf_representing_container_destination;

        let Ok(path_slice_representing_relative_resource_subpath) =
            path_slice_representing_canonicalized_host_resource_file
                .strip_prefix(path_buf_representing_host_mount_source)
        else {
            continue;
        };

        let path_buf_representing_candidate_resource_path_inside_sandbox =
            if path_slice_representing_relative_resource_subpath.as_os_str().is_empty() {
                path_buf_representing_container_mount_destination.clone()
            } else {
                if !path_buf_representing_host_mount_source.is_dir() {
                    continue;
                }

                path_buf_representing_container_mount_destination.join(path_slice_representing_relative_resource_subpath)
            };

        if determine_if_candidate_path_preserves_original_resource(
            &path_buf_representing_candidate_resource_path_inside_sandbox,
        ) {
            return Some(path_buf_representing_candidate_resource_path_inside_sandbox);
        }
    }

    None
}

/// 根据已经通过预检的挂载规格，将次级资源参数投影至沙箱内部。
/// 严格依据参数集合来源及索引回填，不进行全局字符串替换。
fn try_project_secondary_resource_arguments_into_sandbox(
    sandbox_context_representing_runtime_environment: &SandboxContext,
    target_specification_representing_validated_execution: &mut TargetSpecification,
    slice_of_verified_mount_specifications: &[MountSpecification],
) -> Result<(), String> {
    use crate::core_data_structures::SecondaryResourceArgumentOrigin;

    let path_buf_representing_canonicalized_physical_sandbox_home_directory = fs_absolute_path_secure(
        &sandbox_context_representing_runtime_environment
            .path_buf_representing_sandbox_home_directory,
    );

    let path_slice_representing_virtual_home_directory_inside_sandbox =
        sandbox_context_representing_runtime_environment
            .path_buf_representing_host_home_directory
            .as_path();

    for discovered_secondary_resource_representing_argument_awaiting_projection in &target_specification_representing_validated_execution
        .vector_of_discovered_secondary_resources
    {
        let option_representing_projected_resource_path =
            resolve_secondary_resource_path_inside_sandbox(
                &discovered_secondary_resource_representing_argument_awaiting_projection
                    .path_buf_representing_canonicalized_host_resource_file,
                &path_buf_representing_canonicalized_physical_sandbox_home_directory,
                path_slice_representing_virtual_home_directory_inside_sandbox,
                slice_of_verified_mount_specifications,
            );

        let Some(path_buf_representing_projected_resource_path) =
            option_representing_projected_resource_path
        else {
            return Err(format!(
                "Secondary resource has no consistent effective mount mapping. Original argument: {:?}. Expected host resource: {:?}.",
                discovered_secondary_resource_representing_argument_awaiting_projection
                    .string_representing_original_resource_argument,
                discovered_secondary_resource_representing_argument_awaiting_projection
                    .path_buf_representing_canonicalized_host_resource_file,
            ));
        };

        let vector_of_strings_representing_selected_argument_collection =
            match discovered_secondary_resource_representing_argument_awaiting_projection
                .secondary_resource_argument_origin_representing_argument_collection
            {
                SecondaryResourceArgumentOrigin::LauncherPrefixArgument => {
                    &mut target_specification_representing_validated_execution
                        .vector_of_strings_representing_launcher_prefix_commands
                }

                SecondaryResourceArgumentOrigin::RemainingExecutionArgument => {
                    &mut target_specification_representing_validated_execution
                        .vector_of_strings_representing_remaining_cli_arguments
                }
            };

        let option_representing_mutable_original_argument =
            vector_of_strings_representing_selected_argument_collection.get_mut(
                discovered_secondary_resource_representing_argument_awaiting_projection
                    .unsigned_integer_representing_argument_index_within_collection,
            );

        let Some(string_representing_mutable_original_argument) =
            option_representing_mutable_original_argument
        else {
            return Err(String::from(
                "Secondary resource argument index is inconsistent with the execution specification.",
            ));
        };

        // 防止参数结构发生意外变化后错误改写其他参数。
        if string_representing_mutable_original_argument.as_str()
            != discovered_secondary_resource_representing_argument_awaiting_projection
                .string_representing_original_resource_argument
                .as_str()
        {
            return Err(String::from(
                "Secondary resource argument no longer matches its original value.",
            ));
        }

        *string_representing_mutable_original_argument =
            path_buf_representing_projected_resource_path
                .to_string_lossy()
                .into_owned();
    }
    Ok(())
}


/// 生产管线入口：次级资源投影失败时拒绝启动。
pub fn project_secondary_resource_arguments_into_sandbox(
    sandbox_context_representing_runtime_environment: &SandboxContext,
    target_specification_representing_validated_execution: &mut TargetSpecification,
    slice_of_verified_mount_specifications: &[MountSpecification],
) {
    if let Err(string_representing_secondary_resource_projection_error) =
        try_project_secondary_resource_arguments_into_sandbox(
            sandbox_context_representing_runtime_environment,
            target_specification_representing_validated_execution,
            slice_of_verified_mount_specifications,
        )
    {
        eprintln!(
            "[bwrap-winer] SECURITY BLOCK: {}",
            string_representing_secondary_resource_projection_error,
        );
        std::process::exit(1);
    }
}

#[cfg(test)]
mod primary_target_execution_plan_tests {
    use super::*;
    use std::collections::HashMap;
    use std::path::PathBuf;

    use crate::core_data_structures::ConfigurationPyramid;

    const HOST_HOME: &str = "/home/winer-test-user";

    const SANDBOX_HOME: &str =
        "/home/winer-test-user/.local/share/bwrap-winer/sandboxes/example/sandbox_home";

    pub(super) fn build_test_sandbox_context() -> SandboxContext {
        SandboxContext {
            string_representing_derived_sandbox_identifier: String::from("example"),

            path_buf_representing_host_home_directory: PathBuf::from(HOST_HOME),

            string_representing_host_username: String::from("winer-test-user"),

            path_buf_representing_sandbox_home_directory: PathBuf::from(SANDBOX_HOME),

            boolean_flag_indicating_network_enabled: false,
            boolean_flag_indicating_pid_sharing_enabled: false,
            boolean_flag_indicating_ipc_sharing_enabled: false,
            boolean_flag_indicating_full_device_passthrough_enabled: false,
            boolean_flag_indicating_gamemode_enabled: false,

            configuration_pyramid_representing_all_layers: ConfigurationPyramid::new(
                HashMap::new(),
                HashMap::new(),
                HashMap::new(),
            ),
        }
    }

    pub(super) fn build_test_target_specification(
        target_category_enum_representing_execution_type: TargetCategory,
    ) -> TargetSpecification {
        TargetSpecification {
            string_representing_raw_user_input_target: String::new(),

            option_representing_absolute_path_to_primary_target_executable: None,

            vector_of_strings_representing_launcher_prefix_commands: Vec::new(),

            vector_of_discovered_secondary_resources: Vec::new(),

            target_category_enum_representing_execution_type,

            vector_of_strings_representing_remaining_cli_arguments: Vec::new(),
        }
    }

    pub(super) fn resolve_physical_target_execution_plan(
        string_slice_representing_host_absolute_target_path: &str,
    ) -> PrimaryTargetExecutionPlan {
        build_primary_target_execution_plan_with_resolved_penetration_depth(
            &build_test_sandbox_context(),
            &build_test_target_specification(TargetCategory::PhysicalWindowsExecutable {
                path_buf_representing_host_absolute_path: PathBuf::from(
                    string_slice_representing_host_absolute_target_path,
                ),
            }),
            1,
        )
    }

    #[test]
    fn external_physical_target_preserves_original_path() {
        let plan = resolve_physical_target_execution_plan("/mnt/winer-test/games/game.exe");

        assert_eq!(
            plan.option_representing_host_absolute_path_to_primary_target_executable,
            Some(PathBuf::from("/mnt/winer-test/games/game.exe")),
        );

        assert_eq!(
            plan.string_representing_primary_target_argument_inside_sandbox,
            "/mnt/winer-test/games/game.exe",
        );

        assert_eq!(
            plan.path_buf_representing_working_directory_inside_sandbox,
            PathBuf::from("/mnt/winer-test/games"),
        );
    }

    #[test]
    fn host_home_external_target_preserves_original_path() {
        let plan =
            resolve_physical_target_execution_plan("/home/winer-test-user/Downloads/setup.exe");

        assert_eq!(
            plan.string_representing_primary_target_argument_inside_sandbox,
            "/home/winer-test-user/Downloads/setup.exe",
        );

        assert_eq!(
            plan.path_buf_representing_working_directory_inside_sandbox,
            PathBuf::from("/home/winer-test-user/Downloads"),
        );
    }

    #[test]
    fn sandbox_internal_target_projects_into_virtual_home() {
        let string_representing_host_target_path =
            format!("{}/.wine/drive_c/Program Files/Game/game.exe", SANDBOX_HOME,);

        let plan = resolve_physical_target_execution_plan(&string_representing_host_target_path);

        assert_eq!(
            plan.option_representing_host_absolute_path_to_primary_target_executable,
            Some(PathBuf::from(&string_representing_host_target_path)),
        );

        assert_eq!(
            plan.string_representing_primary_target_argument_inside_sandbox,
            "/home/winer-test-user/.wine/drive_c/Program Files/Game/game.exe",
        );

        assert_eq!(
            plan.path_buf_representing_working_directory_inside_sandbox,
            PathBuf::from("/home/winer-test-user/.wine/drive_c/Program Files/Game",),
        );
    }

    #[test]
    fn sandbox_home_root_target_uses_virtual_home_as_working_directory() {
        let plan = resolve_physical_target_execution_plan(&format!("{}/setup.exe", SANDBOX_HOME));

        assert_eq!(
            plan.string_representing_primary_target_argument_inside_sandbox,
            "/home/winer-test-user/setup.exe",
        );

        assert_eq!(
            plan.path_buf_representing_working_directory_inside_sandbox,
            PathBuf::from(HOST_HOME),
        );
    }

    #[test]
    fn sandbox_home_matching_is_component_aware() {
        let string_representing_external_target_path = format!("{}-other/game.exe", SANDBOX_HOME);

        let plan =
            resolve_physical_target_execution_plan(&string_representing_external_target_path);

        assert_eq!(
            plan.string_representing_primary_target_argument_inside_sandbox,
            string_representing_external_target_path,
        );
    }

    #[test]
    fn virtual_command_uses_virtual_home_as_working_directory() {
        let plan = resolve_primary_target_execution_plan(
            &build_test_sandbox_context(),
            &build_test_target_specification(TargetCategory::VirtualWineCommand {
                string_representing_command_name: String::from("cmd"),
            }),
        );

        assert_eq!(
            plan.option_representing_host_absolute_path_to_primary_target_executable,
            None,
        );

        assert_eq!(
            plan.string_representing_primary_target_argument_inside_sandbox,
            "cmd",
        );

        assert_eq!(
            plan.path_buf_representing_working_directory_inside_sandbox,
            PathBuf::from(HOST_HOME),
        );
    }

    #[test]
    fn multicall_tool_uses_virtual_home_as_working_directory() {
        let plan = resolve_primary_target_execution_plan(
            &build_test_sandbox_context(),
            &build_test_target_specification(TargetCategory::WineMulticallTool {
                string_representing_subcommand_name: String::from("wineboot"),
            }),
        );

        assert_eq!(
            plan.option_representing_host_absolute_path_to_primary_target_executable,
            None,
        );

        assert_eq!(
            plan.string_representing_primary_target_argument_inside_sandbox,
            "wineboot",
        );

        assert_eq!(
            plan.path_buf_representing_working_directory_inside_sandbox,
            PathBuf::from(HOST_HOME),
        );
    }
}

#[cfg(test)]
mod primary_target_mount_authorization_tests {
    use super::primary_target_execution_plan_tests::{
        build_test_sandbox_context, build_test_target_specification,
        resolve_physical_target_execution_plan,
    };
    use super::*;

    #[test]
    fn external_primary_target_requires_automatic_mount() {
        let plan = resolve_physical_target_execution_plan("/mnt/winer-test/games/game.exe");

        let mount = plan
            .option_representing_automatic_mount_specification_for_primary_target
            .unwrap();

        assert!(!mount.boolean_flag_indicating_try_only);
        assert!(!mount.boolean_flag_indicating_host_directory_creation_allowed);
    }

    #[test]
    fn sandbox_internal_primary_target_requires_no_automatic_mount() {
        let plan = resolve_physical_target_execution_plan(
            "/home/winer-test-user/.local/share/bwrap-winer/sandboxes/example/sandbox_home/game.exe",
        );

        assert!(
            plan.option_representing_automatic_mount_specification_for_primary_target
                .is_none()
        );
    }

    #[test]
    fn virtual_primary_target_requires_no_automatic_mount() {
        let plan = resolve_primary_target_execution_plan(
            &build_test_sandbox_context(),
            &build_test_target_specification(TargetCategory::VirtualWineCommand {
                string_representing_command_name: String::from("cmd"),
            }),
        );

        assert!(
            plan.option_representing_automatic_mount_specification_for_primary_target
                .is_none()
        );
    }
}

#[cfg(test)]
mod ephemeral_primary_target_execution_tests {
    use super::*;
    use std::path::PathBuf;

    use super::primary_target_execution_plan_tests::{
        build_test_sandbox_context, build_test_target_specification,
    };

    fn resolve_physical_target_with_explicit_penetration_depth(
        string_slice_representing_host_target_path: &str,
        unsigned_integer_representing_penetrate_depth: usize,
    ) -> PrimaryTargetExecutionPlan {
        build_primary_target_execution_plan_with_resolved_penetration_depth(
            &build_test_sandbox_context(),
            &build_test_target_specification(TargetCategory::PhysicalWindowsExecutable {
                path_buf_representing_host_absolute_path: PathBuf::from(
                    string_slice_representing_host_target_path,
                ),
            }),
            unsigned_integer_representing_penetrate_depth,
        )
    }

    #[test]
    fn zero_penetration_relocates_external_primary_target() {
        let plan = resolve_physical_target_with_explicit_penetration_depth(
            "/mnt/winer-test/downloads/setup.exe",
            0,
        );

        assert_eq!(
            plan.option_representing_host_absolute_path_to_primary_target_executable,
            Some(PathBuf::from("/mnt/winer-test/downloads/setup.exe")),
        );

        assert_eq!(
            plan.string_representing_primary_target_argument_inside_sandbox,
            "/tmp/bwrap-winer/runtime/setup.exe",
        );

        assert_eq!(
            plan.path_buf_representing_working_directory_inside_sandbox,
            PathBuf::from("/tmp/bwrap-winer/runtime"),
        );

        let mount = plan
            .option_representing_automatic_mount_specification_for_primary_target
            .unwrap();

        assert_eq!(
            mount.path_buf_representing_host_source,
            PathBuf::from("/mnt/winer-test/downloads/setup.exe"),
        );

        assert_eq!(
            mount.path_buf_representing_container_destination,
            PathBuf::from("/tmp/bwrap-winer/runtime/setup.exe"),
        );

        assert_eq!(
            mount.mount_specification_origin_representing_authorization_source,
            MountSpecificationOrigin::PrimaryTargetEphemeralRelocation,
        );

        assert!(mount.boolean_flag_indicating_readonly);
        assert!(!mount.boolean_flag_indicating_try_only);
        assert!(!mount.boolean_flag_indicating_host_directory_creation_allowed);
    }

    #[test]
    fn zero_penetration_accepts_file_directly_under_host_home() {
        let plan = resolve_physical_target_with_explicit_penetration_depth(
            "/home/winer-test-user/setup.exe",
            0,
        );

        assert_eq!(
            plan.string_representing_primary_target_argument_inside_sandbox,
            "/tmp/bwrap-winer/runtime/setup.exe",
        );
    }

    #[test]
    fn zero_penetration_accepts_file_directly_under_shared_directory() {
        let plan = resolve_physical_target_with_explicit_penetration_depth("/mnt/setup.exe", 0);

        assert_eq!(
            plan.string_representing_primary_target_argument_inside_sandbox,
            "/tmp/bwrap-winer/runtime/setup.exe",
        );
    }

    #[test]
    fn zero_penetration_preserves_filename_with_spaces() {
        let plan = resolve_physical_target_with_explicit_penetration_depth(
            "/mnt/winer-test/Game Setup.exe",
            0,
        );

        assert_eq!(
            plan.string_representing_primary_target_argument_inside_sandbox,
            "/tmp/bwrap-winer/runtime/Game Setup.exe",
        );
    }

    #[test]
    fn zero_penetration_preserves_sandbox_internal_program() {
        let plan = resolve_physical_target_with_explicit_penetration_depth(
            "/home/winer-test-user/.local/share/bwrap-winer/sandboxes/example/sandbox_home/game/game.exe",
            0,
        );

        assert_eq!(
            plan.string_representing_primary_target_argument_inside_sandbox,
            "/home/winer-test-user/game/game.exe",
        );

        assert_eq!(
            plan.path_buf_representing_working_directory_inside_sandbox,
            PathBuf::from("/home/winer-test-user/game"),
        );

        assert!(
            plan.option_representing_automatic_mount_specification_for_primary_target
                .is_none()
        );
    }

    #[test]
    fn positive_penetration_preserves_original_execution_path() {
        let plan = resolve_physical_target_with_explicit_penetration_depth(
            "/mnt/winer-test/game/game.exe",
            1,
        );

        assert_eq!(
            plan.string_representing_primary_target_argument_inside_sandbox,
            "/mnt/winer-test/game/game.exe",
        );

        let mount = plan
            .option_representing_automatic_mount_specification_for_primary_target
            .unwrap();

        assert_eq!(
            mount.path_buf_representing_host_source,
            PathBuf::from("/mnt/winer-test/game"),
        );

        assert!(!mount.boolean_flag_indicating_readonly);
    }

    #[test]
    fn zero_penetration_does_not_relocate_virtual_command() {
        let plan = build_primary_target_execution_plan_with_resolved_penetration_depth(
            &build_test_sandbox_context(),
            &build_test_target_specification(TargetCategory::VirtualWineCommand {
                string_representing_command_name: String::from("cmd"),
            }),
            0,
        );

        assert_eq!(
            plan.string_representing_primary_target_argument_inside_sandbox,
            "cmd",
        );

        assert_eq!(
            plan.path_buf_representing_working_directory_inside_sandbox,
            PathBuf::from("/home/winer-test-user"),
        );

        assert!(
            plan.option_representing_automatic_mount_specification_for_primary_target
                .is_none()
        );
    }
}

#[cfg(test)]
mod secondary_resource_path_projection_tests {
    use super::*;
    use std::path::PathBuf;

    const HOST_HOME: &str = "/home/winer-test-user";

    const SANDBOX_HOME: &str =
        "/home/winer-test-user/.local/share/bwrap-winer/sandboxes/example/sandbox_home";

    fn build_mount(
        source: &str,
        destination: &str,
        origin: MountSpecificationOrigin,
    ) -> MountSpecification {
        MountSpecification {
            mount_specification_origin_representing_authorization_source: origin,
            path_buf_representing_host_source: PathBuf::from(source),
            path_buf_representing_container_destination: PathBuf::from(destination),
            boolean_flag_indicating_readonly: true,
            boolean_flag_indicating_try_only: true,
            boolean_flag_indicating_host_directory_creation_allowed: false,
        }
    }

    fn project(resource: &str, mounts: &[MountSpecification]) -> Option<PathBuf> {
        resolve_secondary_resource_path_inside_sandbox(
            Path::new(resource),
            Path::new(SANDBOX_HOME),
            Path::new(HOST_HOME),
            mounts,
        )
    }

    #[test]
    fn internal_resource_projects_into_virtual_home() {
        let resource = format!("{SANDBOX_HOME}/.wine/drive_c/game/data.bin");

        assert_eq!(
            project(&resource, &[]),
            Some(PathBuf::from(
                "/home/winer-test-user/.wine/drive_c/game/data.bin"
            )),
        );
    }

    #[test]
    fn verified_file_mount_preserves_original_absolute_path() {
        let resource = "/mnt/games/data.bin";

        let mounts = vec![build_mount(
            resource,
            resource,
            MountSpecificationOrigin::SecondaryResourceAutomaticPenetration,
        )];

        assert_eq!(project(resource, &mounts), Some(PathBuf::from(resource)),);
    }

    #[test]
    fn relocated_file_mount_uses_container_destination() {
        let mounts = vec![build_mount(
            "/mnt/games/data.bin",
            "/resources/data.bin",
            MountSpecificationOrigin::SecondaryResourceAutomaticPenetration,
        )];

        assert_eq!(
            project("/mnt/games/data.bin", &mounts),
            Some(PathBuf::from("/resources/data.bin")),
        );
    }

    #[test]
    fn directory_mount_preserves_relative_resource_subpath() {
        let fixture =
            super::effective_container_path_backing_tests::TemporaryFilesystemFixture::new();

        let directory = fixture.directory("games");
        fixture.directory("games/assets");
        let resource = fixture.file("games/assets/data.bin");

        let mounts = vec![build_mount(
            directory.to_str().unwrap(),
            "/resources",
            MountSpecificationOrigin::SecondaryResourceAutomaticPenetration,
        )];

        assert_eq!(
            project(resource.to_str().unwrap(), &mounts),
            Some(PathBuf::from("/resources/assets/data.bin")),
        );
    }

    #[test]
    fn unverified_external_resource_has_no_projection() {
        assert_eq!(project("/mnt/games/data.bin", &[]), None,);
    }

    #[test]
    fn explicit_mount_can_supply_consistent_resource_projection() {
        let resource = "/mnt/games/data.bin";

        let mounts = vec![build_mount(
            resource,
            resource,
            MountSpecificationOrigin::UserExplicitReadOnlyMount,
        )];

        assert_eq!(
            project(resource, &mounts),
            Some(PathBuf::from(resource)),
        );
    }

    #[test]
    fn mount_source_matching_is_component_aware() {
        let mounts = vec![build_mount(
            "/mnt/game",
            "/resources",
            MountSpecificationOrigin::SecondaryResourceAutomaticPenetration,
        )];

        assert_eq!(project("/mnt/game-other/data.bin", &mounts), None,);
    }

    #[test]
    fn internal_home_matching_is_component_aware() {
        let resource = format!("{SANDBOX_HOME}-other/data.bin");

        assert_eq!(project(&resource, &[]), None,);
    }

    #[test]
    fn rejects_resource_replaced_at_original_destination() {
        let resource = "/mnt/games/data.bin";

        let mounts = [
            build_mount(
                resource,
                resource,
                MountSpecificationOrigin::SecondaryResourceAutomaticPenetration,
            ),
            build_mount(
                "/mnt/replacement/data.bin",
                resource,
                MountSpecificationOrigin::UserExplicitReadOnlyMount,
            ),
        ];

        assert_eq!(project(resource, &mounts), None);
    }

    #[test]
    fn finds_alternative_mapping_after_original_destination_is_replaced() {
        let resource = "/mnt/games/data.bin";

        let mounts = [
            build_mount(
                resource,
                resource,
                MountSpecificationOrigin::SecondaryResourceAutomaticPenetration,
            ),
            build_mount(
                "/mnt/replacement/data.bin",
                resource,
                MountSpecificationOrigin::UserExplicitReadOnlyMount,
            ),
            build_mount(
                resource,
                "/alternative/data.bin",
                MountSpecificationOrigin::UserExplicitReadOnlyMount,
            ),
        ];

        assert_eq!(
            project(resource, &mounts),
            Some(PathBuf::from("/alternative/data.bin")),
        );
    }

    #[test]
    fn rejects_alternative_mapping_that_is_also_replaced() {
        let resource = "/mnt/games/data.bin";

        let mounts = [
            build_mount(
                resource,
                resource,
                MountSpecificationOrigin::SecondaryResourceAutomaticPenetration,
            ),
            build_mount(
                resource,
                "/alternative/data.bin",
                MountSpecificationOrigin::UserExplicitReadOnlyMount,
            ),
            build_mount(
                "/mnt/replacement/first.bin",
                resource,
                MountSpecificationOrigin::UserExplicitReadOnlyMount,
            ),
            build_mount(
                "/mnt/replacement/second.bin",
                "/alternative/data.bin",
                MountSpecificationOrigin::HostRuntimeIntegration,
            ),
        ];

        assert_eq!(project(resource, &mounts), None);
    }

    #[test]
    fn rejects_replaced_persistent_home_resource() {
        let resource = format!("{SANDBOX_HOME}/data.bin");
        let destination = format!("{HOST_HOME}/data.bin");

        let mounts = [
            build_mount(
                "/mnt/replacement/data.bin",
                &destination,
                MountSpecificationOrigin::UserExplicitReadOnlyMount,
            ),
        ];

        assert_eq!(project(&resource, &mounts), None);
    }

    #[test]
    fn finds_alternative_mapping_for_replaced_persistent_home_resource() {
        let resource = format!("{SANDBOX_HOME}/data.bin");
        let destination = format!("{HOST_HOME}/data.bin");

        let mounts = [
            build_mount(
                "/mnt/replacement/data.bin",
                &destination,
                MountSpecificationOrigin::UserExplicitReadOnlyMount,
            ),
            build_mount(
                &resource,
                "/alternative/data.bin",
                MountSpecificationOrigin::UserExplicitReadOnlyMount,
            ),
        ];

        assert_eq!(
            project(&resource, &mounts),
            Some(PathBuf::from("/alternative/data.bin")),
        );
    }

    #[test]
    fn rejects_resource_hidden_by_later_ancestor_mount() {
        let fixture =
            super::effective_container_path_backing_tests::TemporaryFilesystemFixture::new();

        let replacement = fixture.directory("replacement");
        fixture.file("replacement/data.bin");

        let resource = "/mnt/games/data.bin";

        let mounts = [
            build_mount(
                resource,
                resource,
                MountSpecificationOrigin::SecondaryResourceAutomaticPenetration,
            ),
            build_mount(
                replacement.to_str().unwrap(),
                "/mnt/games",
                MountSpecificationOrigin::UserExplicitReadOnlyMount,
            ),
        ];

        assert_eq!(project(resource, &mounts), None);
    }

    #[test]
    fn prefers_original_absolute_path_over_alternative_mapping() {
        let resource = "/mnt/games/data.bin";

        let mounts = [
            build_mount(
                resource,
                resource,
                MountSpecificationOrigin::SecondaryResourceAutomaticPenetration,
            ),
            build_mount(
                resource,
                "/alternative/data.bin",
                MountSpecificationOrigin::UserExplicitReadOnlyMount,
            ),
        ];

        assert_eq!(
            project(resource, &mounts),
            Some(PathBuf::from(resource)),
        );
    }

    #[test]
    fn accepts_consistent_explicit_readwrite_mapping() {
        let resource = "/mnt/games/data.bin";

        let mut mount = build_mount(
            resource,
            "/resources/data.bin",
            MountSpecificationOrigin::UserExplicitReadWriteMount,
        );

        mount.boolean_flag_indicating_readonly = false;
        mount.boolean_flag_indicating_try_only = false;

        assert_eq!(
            project(resource, &[mount]),
            Some(PathBuf::from("/resources/data.bin")),
        );
    }
}

#[cfg(test)]
mod secondary_resource_argument_projection_tests {
    use super::*;
    use std::path::PathBuf;

    use crate::core_data_structures::{
        DiscoveredSecondaryResource, SecondaryResourceArgumentOrigin,
    };

    use super::primary_target_execution_plan_tests::{
        build_test_sandbox_context, build_test_target_specification,
    };

    const HOST_RESOURCE: &str = "/mnt/winer-test/assets/data.bin";
    const CONTAINER_RESOURCE: &str = "/resources/data.bin";

    fn build_discovered_resource(
        origin: SecondaryResourceArgumentOrigin,
        index: usize,
        original_argument: &str,
    ) -> DiscoveredSecondaryResource {
        DiscoveredSecondaryResource {
            secondary_resource_argument_origin_representing_argument_collection: origin,
            unsigned_integer_representing_argument_index_within_collection: index,
            string_representing_original_resource_argument: original_argument.to_string(),
            path_buf_representing_canonicalized_host_resource_file: PathBuf::from(HOST_RESOURCE),
        }
    }

    fn build_verified_mount() -> MountSpecification {
        MountSpecification {
            mount_specification_origin_representing_authorization_source:
                MountSpecificationOrigin::SecondaryResourceAutomaticPenetration,
            path_buf_representing_host_source: PathBuf::from(HOST_RESOURCE),
            path_buf_representing_container_destination: PathBuf::from(CONTAINER_RESOURCE),
            boolean_flag_indicating_readonly: true,
            boolean_flag_indicating_try_only: true,
            boolean_flag_indicating_host_directory_creation_allowed: false,
        }
    }

    fn build_virtual_target() -> TargetSpecification {
        build_test_target_specification(TargetCategory::VirtualWineCommand {
            string_representing_command_name: String::from("cmd"),
        })
    }

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    #[test]
    fn projects_only_the_discovered_argument_index() {
        let context = build_test_sandbox_context();
        let mut target = build_virtual_target();

        target.vector_of_strings_representing_remaining_cli_arguments =
            strings(&["/c", "./data.bin", "./data.bin", "", "hello world"]);

        target.vector_of_discovered_secondary_resources = vec![build_discovered_resource(
            SecondaryResourceArgumentOrigin::RemainingExecutionArgument,
            1,
            "./data.bin",
        )];

        project_secondary_resource_arguments_into_sandbox(
            &context,
            &mut target,
            &[build_verified_mount()],
        );

        assert_eq!(
            target.vector_of_strings_representing_remaining_cli_arguments,
            strings(&["/c", CONTAINER_RESOURCE, "./data.bin", "", "hello world"]),
        );
    }

    #[test]
    fn projects_repeated_resource_occurrences_independently() {
        let context = build_test_sandbox_context();
        let mut target = build_virtual_target();

        target.vector_of_strings_representing_remaining_cli_arguments =
            strings(&["./data.bin", "--compare", "../assets/data.bin"]);

        target.vector_of_discovered_secondary_resources = vec![
            build_discovered_resource(
                SecondaryResourceArgumentOrigin::RemainingExecutionArgument,
                0,
                "./data.bin",
            ),
            build_discovered_resource(
                SecondaryResourceArgumentOrigin::RemainingExecutionArgument,
                2,
                "../assets/data.bin",
            ),
        ];

        project_secondary_resource_arguments_into_sandbox(
            &context,
            &mut target,
            &[build_verified_mount()],
        );

        assert_eq!(
            target.vector_of_strings_representing_remaining_cli_arguments,
            strings(&[CONTAINER_RESOURCE, "--compare", CONTAINER_RESOURCE]),
        );
    }

    #[test]
    fn projects_prefix_and_remaining_arguments_independently() {
        let context = build_test_sandbox_context();
        let mut target = build_virtual_target();

        target.vector_of_strings_representing_launcher_prefix_commands =
            strings(&["explorer", "/desktop=sandbox,1280x720", "./data.bin"]);

        target.vector_of_strings_representing_remaining_cli_arguments =
            strings(&["--input", "./data.bin"]);

        target.vector_of_discovered_secondary_resources = vec![
            build_discovered_resource(
                SecondaryResourceArgumentOrigin::LauncherPrefixArgument,
                2,
                "./data.bin",
            ),
            build_discovered_resource(
                SecondaryResourceArgumentOrigin::RemainingExecutionArgument,
                1,
                "./data.bin",
            ),
        ];

        project_secondary_resource_arguments_into_sandbox(
            &context,
            &mut target,
            &[build_verified_mount()],
        );

        assert_eq!(
            target.vector_of_strings_representing_launcher_prefix_commands,
            strings(&["explorer", "/desktop=sandbox,1280x720", CONTAINER_RESOURCE]),
        );

        assert_eq!(
            target.vector_of_strings_representing_remaining_cli_arguments,
            strings(&["--input", CONTAINER_RESOURCE]),
        );
    }

    #[test]
    fn rejects_discovered_resource_without_consistent_mapping() {
        let context = build_test_sandbox_context();
        let mut target = build_virtual_target();

        target.vector_of_strings_representing_remaining_cli_arguments =
            strings(&["--input", "./data.bin"]);

        target.vector_of_discovered_secondary_resources = vec![build_discovered_resource(
            SecondaryResourceArgumentOrigin::RemainingExecutionArgument,
            1,
            "./data.bin",
        )];

        let result =
            try_project_secondary_resource_arguments_into_sandbox(
                &context,
                &mut target,
                &[],
            );

        let error = result.expect_err(
            "Discovered resource without an effective mapping must be rejected",
        );

        assert!(error.contains("no consistent effective mount mapping"));
        assert!(error.contains(HOST_RESOURCE));

        assert_eq!(
            target.vector_of_strings_representing_remaining_cli_arguments,
            strings(&["--input", "./data.bin"]),
        );
    }
}

#[cfg(test)]
mod effective_container_path_backing_tests {
    use super::*;
    use std::path::PathBuf;

    pub(super) struct TemporaryFilesystemFixture {
        root: PathBuf,
    }

    impl TemporaryFilesystemFixture {
        pub(super) fn new() -> Self {
            use std::sync::atomic::{AtomicUsize, Ordering};

            static NEXT_ID: AtomicUsize = AtomicUsize::new(0);

            let root = std::env::temp_dir().join(format!(
                "winer-backing-test-{}-{}",
                std::process::id(),
                NEXT_ID.fetch_add(1, Ordering::Relaxed),
            ));

            std::fs::create_dir(&root).unwrap();

            Self { root }
        }

        pub(super) fn directory(&self, name: &str) -> PathBuf {
            let path = self.root.join(name);
            std::fs::create_dir_all(&path).unwrap();
            path
        }

        pub(super) fn file(&self, name: &str) -> PathBuf {
            let path = self.root.join(name);
            std::fs::write(&path, b"fixture").unwrap();
            path
        }
    }

    impl Drop for TemporaryFilesystemFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn build_mount(
        source: &Path,
        destination: &str,
        readonly: bool,
    ) -> MountSpecification {
        MountSpecification {
            mount_specification_origin_representing_authorization_source:
                if readonly {
                    MountSpecificationOrigin::UserExplicitReadOnlyMount
                } else {
                    MountSpecificationOrigin::UserExplicitReadWriteMount
                },

            path_buf_representing_host_source:
                source.to_path_buf(),

            path_buf_representing_container_destination:
                PathBuf::from(destination),

            boolean_flag_indicating_readonly: readonly,

            boolean_flag_indicating_try_only: false,

            boolean_flag_indicating_host_directory_creation_allowed: false,
        }
    }

    fn resolve(
        container_path: &str,
        mounts: &[MountSpecification],
    ) -> Option<crate::core_data_structures::ResolvedContainerPathBacking> {
        resolve_effective_container_path_backing(
            Path::new(container_path),
            Path::new("/physical/sandbox_home"),
            Path::new("/home/test-user"),
            mounts,
        )
    }

    #[test]
    fn resolves_exact_file_mount() {
        let fixture = TemporaryFilesystemFixture::new();
        let file = fixture.file("application.exe");

        let mount = build_mount(&file, "/game/application.exe", true);

        let result = resolve(
            "/game/application.exe",
            &[mount],
        ).unwrap();

        assert_eq!(
            result.path_buf_representing_effective_host_source,
            file,
        );

        assert!(result.boolean_flag_indicating_effective_mount_readonly);
    }

    #[test]
    fn resolves_resource_inside_directory_mount() {
        let fixture = TemporaryFilesystemFixture::new();
        let directory = fixture.directory("game");

        let mount = build_mount(&directory, "/game", false);

        let result = resolve(
            "/game/data/resource.bin",
            &[mount],
        ).unwrap();

        assert_eq!(
            result.path_buf_representing_effective_host_source,
            directory.join("data/resource.bin"),
        );

        assert!(!result.boolean_flag_indicating_effective_mount_readonly);
    }

    #[test]
    fn later_mount_replaces_earlier_mount_at_same_destination() {
        let fixture = TemporaryFilesystemFixture::new();
        let first = fixture.file("first.exe");
        let second = fixture.file("second.exe");

        let mounts = [
            build_mount(&first, "/game.exe", true),
            build_mount(&second, "/game.exe", false),
        ];

        let result = resolve("/game.exe", &mounts).unwrap();

        assert_eq!(
            result.path_buf_representing_effective_host_source,
            second,
        );

        assert!(!result.boolean_flag_indicating_effective_mount_readonly);
    }

    #[test]
    fn later_child_mount_overrides_parent_mapping() {
        let fixture = TemporaryFilesystemFixture::new();
        let directory = fixture.directory("game");
        let replacement = fixture.file("replacement.exe");

        let mounts = [
            build_mount(&directory, "/game", true),
            build_mount(&replacement, "/game/application.exe", true),
        ];

        let result = resolve(
            "/game/application.exe",
            &mounts,
        ).unwrap();

        assert_eq!(
            result.path_buf_representing_effective_host_source,
            replacement,
        );
    }

    #[test]
    fn later_parent_mount_overrides_earlier_child_mapping() {
        let fixture = TemporaryFilesystemFixture::new();
        let directory = fixture.directory("game");
        let replacement = fixture.file("replacement.exe");

        let mounts = [
            build_mount(&replacement, "/game/application.exe", true),
            build_mount(&directory, "/game", false),
        ];

        let result = resolve(
            "/game/application.exe",
            &mounts,
        ).unwrap();

        assert_eq!(
            result.path_buf_representing_effective_host_source,
            directory.join("application.exe"),
        );
    }

    #[test]
    fn file_mount_cannot_supply_descendant_paths() {
        let fixture = TemporaryFilesystemFixture::new();
        let directory = fixture.directory("game");
        let file = fixture.file("replacement");

        let mounts = [
            build_mount(&directory, "/game", true),
            build_mount(&file, "/game", true),
        ];

        assert!(
            resolve("/game/application.exe", &mounts).is_none()
        );
    }

    #[test]
    fn resolves_persistent_home_mapping() {
        let result = resolve(
            "/home/test-user/.wine/drive_c/game.exe",
            &[],
        ).unwrap();

        assert_eq!(
            result.path_buf_representing_effective_host_source,
            PathBuf::from(
                "/physical/sandbox_home/.wine/drive_c/game.exe",
            ),
        );

        assert!(!result.boolean_flag_indicating_effective_mount_readonly);

        assert!(
            result
                .option_representing_effective_mount_authorization_origin
                .is_none()
        );
    }

    #[test]
    fn explicit_mount_can_override_persistent_home_mapping() {
        let fixture = TemporaryFilesystemFixture::new();
        let replacement = fixture.file("replacement.exe");

        let mount = build_mount(
            &replacement,
            "/home/test-user/game.exe",
            true,
        );

        let result = resolve(
            "/home/test-user/game.exe",
            &[mount],
        ).unwrap();

        assert_eq!(
            result.path_buf_representing_effective_host_source,
            replacement,
        );
    }

    #[test]
    fn resolves_base_readonly_filesystem_mapping() {
        let result = resolve("/usr/bin", &[]).unwrap();

        assert_eq!(
            result.path_buf_representing_effective_host_source,
            PathBuf::from("/usr/bin"),
        );

        assert!(result.boolean_flag_indicating_effective_mount_readonly);
    }

    #[test]
    fn does_not_infer_host_backing_for_unmapped_tmpfs_paths() {
        assert!(
            resolve("/tmp/unmapped-resource.bin", &[]).is_none()
        );
    }

    #[test]
    fn does_not_infer_host_backing_for_unmapped_run_paths() {
        assert!(
            resolve("/run/unmapped-resource", &[]).is_none()
        );
    }

    #[test]
    fn rejects_relative_container_paths() {
        assert!(
            resolve("game/application.exe", &[]).is_none()
        );
    }

    #[test]
    fn uses_component_aware_destination_matching() {
        let fixture = TemporaryFilesystemFixture::new();
        let directory = fixture.directory("data");

        let mount = build_mount(&directory, "/data", true);

        assert!(
            resolve("/database/resource.bin", &[mount]).is_none()
        );
    }

    #[test]
    fn preserves_effective_mount_authorization_origin() {
        let fixture = TemporaryFilesystemFixture::new();
        let file = fixture.file("resource.bin");

        let mut mount = build_mount(
            &file,
            "/resource.bin",
            true,
        );

        mount.mount_specification_origin_representing_authorization_source =
            MountSpecificationOrigin::SecondaryResourceAutomaticPenetration;

        let result = resolve(
            "/resource.bin",
            &[mount],
        ).unwrap();

        assert_eq!(
            result.option_representing_effective_mount_authorization_origin,
            Some(
                MountSpecificationOrigin::SecondaryResourceAutomaticPenetration,
            ),
        );
    }

    fn validate_file(
        expected: &Path,
        destination: &str,
        readonly: Option<bool>,
        mounts: &[MountSpecification],
    ) -> Result<(), String> {
        validate_required_container_path_backing(
            "Test resource",
            expected,
            Path::new(destination),
            readonly,
            Path::new("/physical/sandbox_home"),
            Path::new("/home/test-user"),
            mounts,
        )
    }

    fn validate_directory(
        expected: &Path,
        destination: &str,
        readonly: bool,
        mounts: &[MountSpecification],
    ) -> Result<(), String> {
        validate_required_directory_mount_consistency(
            "Test directory",
            expected,
            Path::new(destination),
            readonly,
            Path::new("/physical/sandbox_home"),
            Path::new("/home/test-user"),
            mounts,
        )
    }

    #[test]
    fn required_file_accepts_original_source() {
        let fixture = TemporaryFilesystemFixture::new();
        let file = fixture.file("game.exe");

        assert!(
            validate_file(
                &file,
                "/game.exe",
                Some(true),
                &[build_mount(&file, "/game.exe", true)],
            ).is_ok()
        );
    }

    #[test]
    fn required_file_rejects_replacement_source() {
        let fixture = TemporaryFilesystemFixture::new();
        let original = fixture.file("original.exe");
        let replacement = fixture.file("replacement.exe");

        assert!(
            validate_file(
                &original,
                "/game.exe",
                None,
                &[build_mount(&replacement, "/game.exe", true)],
            ).is_err()
        );
    }

    #[test]
    fn required_readonly_file_rejects_writable_mapping() {
        let fixture = TemporaryFilesystemFixture::new();
        let file = fixture.file("wine");

        assert!(
            validate_file(
                &file,
                "/wine",
                Some(true),
                &[build_mount(&file, "/wine", false)],
            ).is_err()
        );
    }

    #[test]
    fn required_file_rejects_missing_mapping() {
        let fixture = TemporaryFilesystemFixture::new();
        let file = fixture.file("game.exe");

        assert!(
            validate_file(
                &file,
                "/unmapped/game.exe",
                None,
                &[],
            ).is_err()
        );
    }

    #[test]
    fn required_file_accepts_unrelated_child_mount() {
        let fixture = TemporaryFilesystemFixture::new();
        let directory = fixture.directory("game");
        let file = fixture.file("game/game.exe");
        let mods = fixture.directory("mods");

        let mounts = [
            build_mount(&directory, "/game", false),
            build_mount(&mods, "/game/mods", true),
        ];

        assert!(
            validate_file(
                &file,
                "/game/game.exe",
                None,
                &mounts,
            ).is_ok()
        );
    }

    #[test]
    fn required_directory_accepts_consistent_child_mapping() {
        let fixture = TemporaryFilesystemFixture::new();
        let runner = fixture.directory("runner");
        let library = fixture.directory("runner/lib");

        let mounts = [
            build_mount(&runner, "/runner", true),
            build_mount(&library, "/runner/lib", true),
        ];

        assert!(
            validate_directory(
                &runner,
                "/runner",
                true,
                &mounts,
            ).is_ok()
        );
    }

    #[test]
    fn required_directory_rejects_replaced_child_mapping() {
        let fixture = TemporaryFilesystemFixture::new();
        let runner = fixture.directory("runner");
        let replacement = fixture.directory("replacement");

        let mounts = [
            build_mount(&runner, "/runner", true),
            build_mount(&replacement, "/runner/lib", true),
        ];

        assert!(
            validate_directory(
                &runner,
                "/runner",
                true,
                &mounts,
            ).is_err()
        );
    }

    #[test]
    fn required_readonly_directory_rejects_writable_child() {
        let fixture = TemporaryFilesystemFixture::new();
        let runner = fixture.directory("runner");
        let library = fixture.directory("runner/lib");

        let mounts = [
            build_mount(&runner, "/runner", true),
            build_mount(&library, "/runner/lib", false),
        ];

        assert!(
            validate_directory(
                &runner,
                "/runner",
                true,
                &mounts,
            ).is_err()
        );
    }

    #[test]
    fn required_writable_directory_rejects_readonly_child() {
        let fixture = TemporaryFilesystemFixture::new();
        let prefix = fixture.directory("prefix");
        let drive_c = fixture.directory("prefix/drive_c");

        let mounts = [
            build_mount(&prefix, "/prefix", false),
            build_mount(&drive_c, "/prefix/drive_c", true),
        ];

        assert!(
            validate_directory(
                &prefix,
                "/prefix",
                false,
                &mounts,
            ).is_err()
        );
    }

    #[test]
    fn required_directory_accepts_unrelated_mounts() {
        let fixture = TemporaryFilesystemFixture::new();
        let runner = fixture.directory("runner");
        let data = fixture.directory("data");

        let mounts = [
            build_mount(&runner, "/runner", true),
            build_mount(&data, "/data", false),
        ];

        assert!(
            validate_directory(
                &runner,
                "/runner",
                true,
                &mounts,
            ).is_ok()
        );
    }

    #[test]
    fn default_wine_prefix_can_be_created_inside_persistent_home() {
        assert!(
            validate_directory(
                Path::new("/physical/sandbox_home/.wine"),
                "/home/test-user/.wine",
                false,
                &[],
            ).is_ok()
        );
    }

    #[test]
    fn default_wine_prefix_rejects_replaced_home_mapping() {
        let fixture = TemporaryFilesystemFixture::new();
        let replacement = fixture.directory("replacement");

        let mounts = [
            build_mount(
                &replacement,
                "/home/test-user",
                false,
            ),
        ];

        assert!(
            validate_directory(
                Path::new("/physical/sandbox_home/.wine"),
                "/home/test-user/.wine",
                false,
                &mounts,
            ).is_err()
        );
    }
}
