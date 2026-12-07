use crate::file_system_utilities::{
    normalize_absolute_container_mount_destination,
    resolve_container_mount_destination_without_host_canonicalization,
};
use crate::core_data_structures::DiscoveredSecondaryResource;
use crate::core_data_structures::MountSpecificationOrigin;
use crate::core_data_structures::ABSOLUTE_PATH_TO_EPHEMERAL_RUNTIME_DIRECTORY_INSIDE_SANDBOX;
use crate::core_data_structures::PrimaryTargetExecutionPlan;
use std::path::{Path, PathBuf};

use crate::core_data_structures::{
    MountSpecification, SandboxContext, TargetSpecification, ResolvedWineEngine, WineEngineAccessPolicy,
};
use crate::file_system_utilities::{
    fs_absolute_path_secure,
    ensure_mount_point_exists_in_sandbox_home,
    get_unique_non_system_parent_paths,
};

// ==========================================
// 🛡️ 通用安全门禁防线 (Universal Security Shield)
// ==========================================

/// 通用安全门禁防线：通过非独占性共享路径排除法，判断目标路径是否散落在系统的共享大目录中。
/// 用于拦截并阻止任何试图将整个根目录、/usr 等系统核心，以及宿主整个家目录进行自动 bind-mount 的危险行为。
pub fn determine_if_path_is_prohibited_shared_system_directory(
    path_slice_representing_directory_to_check: &Path,
    path_slice_representing_host_home_directory: &Path,
) -> bool {
    let string_representing_directory_path_under_security_inspection = path_slice_representing_directory_to_check.to_string_lossy().into_owned();
    
    // 系统级公共共享容器名单（根目录等直接硬拦截，防止隔离逃逸）
    let array_of_strings_representing_scattered_system_paths = [
        "/", "/usr", "/usr/local", "/opt", "/mnt", "/media", "/etc", "/var", "/sys", "/dev", "/run", "/tmp"
    ];
    
    for string_slice_representing_scattered_path in array_of_strings_representing_scattered_system_paths {
        if string_representing_directory_path_under_security_inspection == string_slice_representing_scattered_path {
            return true;
        }
    }

    // 🚨 核心拦截：绝不允许程序试图自动穿透挂载整个真实的宿主家目录
    if path_slice_representing_directory_to_check == path_slice_representing_host_home_directory {
        return true;
    }

    false
}

// ==========================================
// 🚀 核心挂载规格收集器 (Mount Specification Collector)
// ==========================================


/// 解析显式挂载的容器目的地，禁止宿主物理路径解析介入。
fn resolve_explicit_container_mount_destination_or_terminate(
    path_slice_representing_raw_container_mount_destination: &Path,
) -> PathBuf {
    resolve_container_mount_destination_without_host_canonicalization(
        path_slice_representing_raw_container_mount_destination,
    )
    .unwrap_or_else(|io_error_representing_invalid_container_mount_destination| {
        eprintln!(
            "[bwrap-winer] CRITICAL ERROR: Invalid container mount destination {:?}: {}",
            path_slice_representing_raw_container_mount_destination,
            io_error_representing_invalid_container_mount_destination,
        );
        std::process::exit(1);
    })
}

/// 为已发现的物理文件结算自动挂载范围。
/// 资源发现与访问授权相互独立。
pub(crate) fn resolve_automatic_resource_mount(
    path_slice_representing_host_absolute_resource_file: &Path,
    unsigned_integer_representing_automatic_filesystem_penetration_depth: usize,
    path_slice_representing_canonicalized_host_home_directory: &Path,
    path_slice_representing_canonicalized_physical_sandbox_home_directory: &Path,
    boolean_flag_indicating_optional_mount: bool,
    mount_specification_origin_representing_authorization_source:
        MountSpecificationOrigin,
) -> Option<MountSpecification> {
    if !path_slice_representing_host_absolute_resource_file.is_absolute() || path_slice_representing_host_absolute_resource_file.starts_with(path_slice_representing_canonicalized_physical_sandbox_home_directory) {
        return None;
    }

    let mut path_buf_representing_authorized_host_mount_source = path_slice_representing_host_absolute_resource_file.to_path_buf();
    let mut boolean_flag_indicating_readonly_mount = true;

    for _ in 0..unsigned_integer_representing_automatic_filesystem_penetration_depth {
        let Some(path_slice_representing_candidate_parent_directory) = path_buf_representing_authorized_host_mount_source.parent() else {
            break;
        };

        if determine_if_path_is_prohibited_shared_system_directory(
            path_slice_representing_candidate_parent_directory, path_slice_representing_canonicalized_host_home_directory,
        ) || path_slice_representing_canonicalized_host_home_directory.starts_with(path_slice_representing_candidate_parent_directory)
            || path_slice_representing_canonicalized_physical_sandbox_home_directory.starts_with(path_slice_representing_candidate_parent_directory)
        {
            eprintln!(
                "[bwrap-winer] SECURITY SHIELD: Stopping automatic penetration at {:?}.",
                path_buf_representing_authorized_host_mount_source,
            );
            break;
        }

        path_buf_representing_authorized_host_mount_source = path_slice_representing_candidate_parent_directory.to_path_buf();
        boolean_flag_indicating_readonly_mount = false;
    }

    Some(MountSpecification {
        mount_specification_origin_representing_authorization_source,

        path_buf_representing_host_source: path_buf_representing_authorized_host_mount_source.clone(),
        path_buf_representing_container_destination: path_buf_representing_authorized_host_mount_source,
        boolean_flag_indicating_readonly: boolean_flag_indicating_readonly_mount,
        boolean_flag_indicating_try_only: boolean_flag_indicating_optional_mount,
        boolean_flag_indicating_host_directory_creation_allowed: false,
    })
}

/// 判断其他挂载目的地是否会覆盖独立临时运行空间，
/// 或者在其内部引入额外的宿主文件系统资源。
fn determine_if_mount_destination_overlaps_ephemeral_runtime_directory(
    path_slice_representing_container_mount_destination: &Path,
) -> bool {
    let path_slice_representing_ephemeral_runtime_directory_inside_sandbox =
        Path::new(
            ABSOLUTE_PATH_TO_EPHEMERAL_RUNTIME_DIRECTORY_INSIDE_SANDBOX,
        );

    path_slice_representing_container_mount_destination
        .starts_with(path_slice_representing_ephemeral_runtime_directory_inside_sandbox)
        || path_slice_representing_ephemeral_runtime_directory_inside_sandbox
            .starts_with(path_slice_representing_container_mount_destination)
}

/// 根据显式授权来源判断挂载规格是否违反临时运行空间的保留边界。
/// 授权判断不依赖挂载规格在清单中的排列顺序。
fn determine_if_mount_specification_conflicts_with_ephemeral_runtime_directory(
    mount_specification_representing_candidate_mount: &MountSpecification,
) -> bool {
    mount_specification_representing_candidate_mount
        .mount_specification_origin_representing_authorization_source
        != MountSpecificationOrigin::PrimaryTargetEphemeralRelocation
        && determine_if_mount_destination_overlaps_ephemeral_runtime_directory(
            &mount_specification_representing_candidate_mount
                .path_buf_representing_container_destination,
        )
}



/// 判断挂载是否来源于用户显式文件系统访问授权。
fn determine_if_mount_specification_origin_is_user_explicit(
    mount_specification_origin_representing_authorization_source:
        MountSpecificationOrigin,
) -> bool {
    matches!(
        mount_specification_origin_representing_authorization_source,
        MountSpecificationOrigin::UserExplicitReadWriteMount
            | MountSpecificationOrigin::UserExplicitReadOnlyMount
    )
}

/// 检查用户显式挂载之间是否存在互相矛盾的授权。
/// 目的地相同时，不允许来源路径或读写权限存在歧义。
/// 不在此处禁止具有不同目的地的父子嵌套挂载。
fn validate_user_explicit_mount_authorization_consistency(
    slice_of_mount_specifications: &[MountSpecification],
) -> Result<(), String> {
    for (
        unsigned_integer_representing_current_mount_index,
        mount_specification_representing_current_mount,
    ) in slice_of_mount_specifications.iter().enumerate()
    {
        if !determine_if_mount_specification_origin_is_user_explicit(
            mount_specification_representing_current_mount
                .mount_specification_origin_representing_authorization_source,
        ) {
            continue;
        }

        for mount_specification_representing_previous_mount in
            &slice_of_mount_specifications[
                ..unsigned_integer_representing_current_mount_index
            ]
        {
            if !determine_if_mount_specification_origin_is_user_explicit(
                mount_specification_representing_previous_mount
                    .mount_specification_origin_representing_authorization_source,
            ) {
                continue;
            }

            if mount_specification_representing_current_mount
                .path_buf_representing_container_destination
                != mount_specification_representing_previous_mount
                    .path_buf_representing_container_destination
            {
                continue;
            }

            let boolean_flag_indicating_conflicting_host_sources =
                mount_specification_representing_current_mount
                    .path_buf_representing_host_source
                    != mount_specification_representing_previous_mount
                        .path_buf_representing_host_source;

            let boolean_flag_indicating_conflicting_access_permissions =
                mount_specification_representing_current_mount
                    .boolean_flag_indicating_readonly
                    != mount_specification_representing_previous_mount
                        .boolean_flag_indicating_readonly;

            if boolean_flag_indicating_conflicting_host_sources
                || boolean_flag_indicating_conflicting_access_permissions
            {
                return Err(format!(
                    "Conflicting explicit mount authorizations for destination {:?}. First: {:?}. Second: {:?}. Conflicting sources: {}. Conflicting access permissions: {}.",
                    mount_specification_representing_current_mount
                        .path_buf_representing_container_destination,
                    mount_specification_representing_previous_mount,
                    mount_specification_representing_current_mount,
                    boolean_flag_indicating_conflicting_host_sources,
                    boolean_flag_indicating_conflicting_access_permissions,
                ));
            }
        }
    }

    Ok(())
}

/// 验证临时运行空间的唯一主目标挂载授权。
/// 授权标签不能替代挂载规格本身的一致性检查。
fn validate_ephemeral_primary_target_mount_authorization(
    slice_of_mount_specifications: &[MountSpecification],
    mount_specification_representing_expected_primary_target_mount:
        &MountSpecification,
) -> Result<(), &'static str> {
    let mut iterator_of_ephemeral_primary_target_mounts =
        slice_of_mount_specifications.iter().filter(|mount_specification_representing_candidate_mount| {
            mount_specification_representing_candidate_mount
                .mount_specification_origin_representing_authorization_source
                == MountSpecificationOrigin::PrimaryTargetEphemeralRelocation
        });

    let Some(mount_specification_representing_actual_primary_target_mount) =
        iterator_of_ephemeral_primary_target_mounts.next()
    else {
        return Err("Missing ephemeral primary target mount");
    };

    if iterator_of_ephemeral_primary_target_mounts.next().is_some() {
        return Err("Multiple ephemeral primary target mounts");
    }

    if mount_specification_representing_actual_primary_target_mount
        != mount_specification_representing_expected_primary_target_mount
    {
        return Err("Ephemeral primary target mount differs from execution plan");
    }

    if !mount_specification_representing_actual_primary_target_mount
        .boolean_flag_indicating_readonly
        || mount_specification_representing_actual_primary_target_mount
            .boolean_flag_indicating_try_only
        || mount_specification_representing_actual_primary_target_mount
            .boolean_flag_indicating_host_directory_creation_allowed
    {
        return Err("Invalid ephemeral primary target mount access policy");
    }

    let path_slice_representing_ephemeral_runtime_directory_inside_sandbox =
        Path::new(
            ABSOLUTE_PATH_TO_EPHEMERAL_RUNTIME_DIRECTORY_INSIDE_SANDBOX,
        );

    if mount_specification_representing_actual_primary_target_mount
        .path_buf_representing_container_destination
        .parent()
        != Some(path_slice_representing_ephemeral_runtime_directory_inside_sandbox)
    {
        return Err("Invalid ephemeral primary target mount destination");
    }

    Ok(())
}

/// 独立结算已发现次级物理资源的自动挂载授权。
/// 次级资源的访问授权不依赖主目标执行类型。
fn collect_automatic_mount_specifications_for_secondary_resources(
    slice_of_discovered_secondary_resources:
        &[DiscoveredSecondaryResource],
    unsigned_integer_representing_automatic_filesystem_penetration_depth: usize,
    path_slice_representing_canonicalized_host_home_directory: &Path,
    path_slice_representing_canonicalized_physical_sandbox_home_directory: &Path,
) -> Vec<MountSpecification> {
    slice_of_discovered_secondary_resources
        .iter()
        .filter_map(|discovered_secondary_resource_representing_candidate_automatic_mount| {
            resolve_automatic_resource_mount(
                &discovered_secondary_resource_representing_candidate_automatic_mount
                    .path_buf_representing_canonicalized_host_resource_file,
                unsigned_integer_representing_automatic_filesystem_penetration_depth,
                path_slice_representing_canonicalized_host_home_directory,
                path_slice_representing_canonicalized_physical_sandbox_home_directory,
                true,
                MountSpecificationOrigin::SecondaryResourceAutomaticPenetration,
            )
        })
        .collect()
}


/// 判断两个容器挂载目的地是否相同，或者存在父子覆盖关系。
/// 使用路径成分比较，不使用字符串前缀比较。
fn determine_if_container_mount_destinations_overlap(
    path_slice_representing_first_container_mount_destination: &Path,
    path_slice_representing_second_container_mount_destination: &Path,
) -> bool {
    path_slice_representing_first_container_mount_destination
        .starts_with(path_slice_representing_second_container_mount_destination)
        || path_slice_representing_second_container_mount_destination
            .starts_with(path_slice_representing_first_container_mount_destination)
}

/// 保守消除完全相同的重复挂载规格。
/// 若中间存在可能覆盖该目的地的其他挂载，则保留重复规格，
/// 避免去重操作改变最终挂载顺序所表达的语义。
fn deduplicate_identical_mount_specifications_without_changing_overlay_order(
    vector_of_original_mount_specifications: Vec<MountSpecification>,
) -> Vec<MountSpecification> {
    let mut vector_of_deduplicated_mount_specifications:
        Vec<MountSpecification> = Vec::with_capacity(
            vector_of_original_mount_specifications.len(),
        );

    for mount_specification_representing_candidate_mount in
        vector_of_original_mount_specifications
    {
        let boolean_flag_indicating_redundant_identical_mount =
            vector_of_deduplicated_mount_specifications
                .iter()
                .rev()
                .find(|mount_specification_representing_previously_retained_mount| {
                    determine_if_container_mount_destinations_overlap(
                        &mount_specification_representing_previously_retained_mount
                            .path_buf_representing_container_destination,
                        &mount_specification_representing_candidate_mount
                            .path_buf_representing_container_destination,
                    )
                })
                .is_some_and(|mount_specification_representing_previously_retained_mount| {
                    mount_specification_representing_previously_retained_mount
                        == &mount_specification_representing_candidate_mount
                });

        if !boolean_flag_indicating_redundant_identical_mount {
            vector_of_deduplicated_mount_specifications.push(
                mount_specification_representing_candidate_mount,
            );
        }
    }

    vector_of_deduplicated_mount_specifications
}


/// 判断第一个容器挂载目的地是否为第二个目的地的严格祖先。
/// 相同路径不构成父子依赖关系。
fn determine_if_container_mount_destination_is_strict_ancestor(
    path_slice_representing_candidate_ancestor_destination: &Path,
    path_slice_representing_candidate_descendant_destination: &Path,
) -> bool {
    path_slice_representing_candidate_ancestor_destination
        != path_slice_representing_candidate_descendant_destination
        && path_slice_representing_candidate_descendant_destination
            .starts_with(
                path_slice_representing_candidate_ancestor_destination,
            )
}

/// 仅调整用户显式挂载之间的父子依赖顺序。
/// 非显式挂载保持原始位置及相对顺序。
fn reorder_user_explicit_mount_specifications_by_ancestor_dependencies(
    mutable_slice_of_mount_specifications: &mut [MountSpecification],
) {
    let vector_of_indices_representing_user_explicit_mount_positions:
        Vec<usize> = mutable_slice_of_mount_specifications
            .iter()
            .enumerate()
            .filter_map(|(unsigned_integer_representing_original_mount_index, mount_specification_representing_candidate_user_explicit_mount)| {
                determine_if_mount_specification_origin_is_user_explicit(
                    mount_specification_representing_candidate_user_explicit_mount
                        .mount_specification_origin_representing_authorization_source,
                ).then_some(unsigned_integer_representing_original_mount_index)
            })
            .collect();

    let mut vector_of_pending_user_explicit_mount_specifications:
        Vec<MountSpecification> =
            vector_of_indices_representing_user_explicit_mount_positions
                .iter()
                .map(|unsigned_integer_representing_original_mount_index| {
                    mutable_slice_of_mount_specifications[*unsigned_integer_representing_original_mount_index].clone()
                })
                .collect();

    for unsigned_integer_representing_destination_mount_index in
        vector_of_indices_representing_user_explicit_mount_positions
    {
        let unsigned_integer_representing_next_eligible_mount_index =
            vector_of_pending_user_explicit_mount_specifications
                .iter()
                .position(|mount_specification_representing_pending_candidate_mount| {
                    !vector_of_pending_user_explicit_mount_specifications
                        .iter()
                        .any(|mount_specification_representing_potential_ancestor_mount| {
                            determine_if_container_mount_destination_is_strict_ancestor(
                                &mount_specification_representing_potential_ancestor_mount
                                    .path_buf_representing_container_destination,
                                &mount_specification_representing_pending_candidate_mount
                                    .path_buf_representing_container_destination,
                            )
                        })
                })
                .expect(
                    "Strict ancestor mount dependencies cannot form a cycle",
                );

        mutable_slice_of_mount_specifications[
            unsigned_integer_representing_destination_mount_index
        ] = vector_of_pending_user_explicit_mount_specifications.remove(
            unsigned_integer_representing_next_eligible_mount_index,
        );
    }
}


/// 用户显式挂载优先于可选的宿主运行环境自动集成。
/// 自动集成不得覆盖或侵入用户已经明确授权的挂载范围。
fn suppress_optional_host_runtime_integration_mounts_overlapping_user_explicit_authorizations(
    vector_of_mount_specifications: Vec<MountSpecification>,
) -> Vec<MountSpecification> {
    let vector_of_user_explicit_mount_destinations: Vec<PathBuf> =
        vector_of_mount_specifications
            .iter()
            .filter(|mount_specification_representing_candidate_mount| {
                determine_if_mount_specification_origin_is_user_explicit(
                    mount_specification_representing_candidate_mount
                        .mount_specification_origin_representing_authorization_source,
                )
            })
            .map(|mount_specification_representing_candidate_mount| {
                mount_specification_representing_candidate_mount
                    .path_buf_representing_container_destination
                    .clone()
            })
            .collect();

    vector_of_mount_specifications
        .into_iter()
        .filter(|mount_specification_representing_candidate_mount| {
            if mount_specification_representing_candidate_mount
                .mount_specification_origin_representing_authorization_source
                != MountSpecificationOrigin::HostRuntimeIntegration
                || !mount_specification_representing_candidate_mount.boolean_flag_indicating_try_only
            {
                return true;
            }

            let option_representing_overlapping_user_explicit_destination =
                vector_of_user_explicit_mount_destinations
                    .iter()
                    .find(|path_buf_representing_user_explicit_mount_destination| {
                        determine_if_container_mount_destinations_overlap(
                            path_buf_representing_user_explicit_mount_destination,
                            &mount_specification_representing_candidate_mount
                                .path_buf_representing_container_destination,
                        )
                    });

            if let Some(path_buf_representing_user_explicit_mount_destination) =
                option_representing_overlapping_user_explicit_destination
            {
                eprintln!(
                    "[bwrap-winer] NOTICE: Skipping optional host runtime integration at {:?} because it overlaps user explicit mount destination {:?}.",
                    mount_specification_representing_candidate_mount
                        .path_buf_representing_container_destination,
                    path_buf_representing_user_explicit_mount_destination,
                );

                return false;
            }

            true
        })
        .collect()
}

pub fn collect_mount_specifications(
    sandbox_context_representing_runtime_environment: &SandboxContext,
    target_specification_representing_validated_execution: &TargetSpecification,
    primary_target_execution_plan_representing_resolved_sandbox_paths: &PrimaryTargetExecutionPlan,
    resolved_wine_engine_representing_selected_execution_engine: &ResolvedWineEngine,
) -> Vec<MountSpecification> {
    let mut vector_of_mount_specifications: Vec<MountSpecification> = Vec::new();
    let configuration_pyramid_representing_all_layers = &sandbox_context_representing_runtime_environment.configuration_pyramid_representing_all_layers;

    let unsigned_integer_representing_resolved_automatic_filesystem_penetration_depth =
        configuration_pyramid_representing_all_layers.resolve_automatic_filesystem_penetration_depth();

    let path_buf_representing_canonicalized_physical_sandbox_home_directory = fs_absolute_path_secure(&sandbox_context_representing_runtime_environment.path_buf_representing_sandbox_home_directory);

    // 主目标与次级资源共享同一自动挂载授权策略。
    let path_buf_representing_canonicalized_host_home_directory = fs_absolute_path_secure(
        &sandbox_context_representing_runtime_environment
            .path_buf_representing_host_home_directory,
    );
    let path_buf_reference_representing_canonicalized_physical_sandbox_home_directory = &path_buf_representing_canonicalized_physical_sandbox_home_directory;
    let unsigned_integer_representing_automatic_filesystem_penetration_depth = unsigned_integer_representing_resolved_automatic_filesystem_penetration_depth;

    // 主目标挂载授权已经在执行规划阶段完成，不再重复推导。
    if let Some(mount_specification_representing_authorized_primary_target_mount) =
        &primary_target_execution_plan_representing_resolved_sandbox_paths
            .option_representing_automatic_mount_specification_for_primary_target
    {
        vector_of_mount_specifications.push(
            mount_specification_representing_authorized_primary_target_mount.clone(),
        );
    }

    // 次级资源独立结算挂载授权，不再依赖主目标执行类型。
    vector_of_mount_specifications.extend(
        collect_automatic_mount_specifications_for_secondary_resources(
            &target_specification_representing_validated_execution
                .vector_of_discovered_secondary_resources,
            unsigned_integer_representing_automatic_filesystem_penetration_depth,
            &path_buf_representing_canonicalized_host_home_directory,
            path_buf_reference_representing_canonicalized_physical_sandbox_home_directory,
        ),
    );

    // ==========================================
    // 环境挂载：WINEPREFIX 与 Wine Runner 目录
    // ==========================================

    let string_representing_wine_prefix_resolved_value = configuration_pyramid_representing_all_layers.resolve_configuration_value("WINEPREFIX", "");
    if !string_representing_wine_prefix_resolved_value.is_empty() {
        let path_buf_representing_custom_wine_prefix = fs_absolute_path_secure(Path::new(&string_representing_wine_prefix_resolved_value));
        
        if path_buf_representing_custom_wine_prefix.starts_with(&path_buf_representing_canonicalized_physical_sandbox_home_directory) {
            let _ = std::fs::create_dir_all(&path_buf_representing_custom_wine_prefix);
        } else {
            vector_of_mount_specifications.push(MountSpecification {
                mount_specification_origin_representing_authorization_source:
                    MountSpecificationOrigin::ExplicitWinePrefixAccess,
                path_buf_representing_host_source: path_buf_representing_custom_wine_prefix.clone(),
                path_buf_representing_container_destination: path_buf_representing_custom_wine_prefix,
                boolean_flag_indicating_readonly: false,
                boolean_flag_indicating_try_only: false,
                boolean_flag_indicating_host_directory_creation_allowed: true,
            });
        }
    }

    // 消费已结算的引擎访问策略，不再重复推导挂载范围。
    let option_representing_authorized_wine_engine_mount_source = match &resolved_wine_engine_representing_selected_execution_engine.wine_engine_access_policy_representing_automatic_filesystem_authorization {
        WineEngineAccessPolicy::BaseFilesystem => None,

        WineEngineAccessPolicy::RunnerDirectory(path_buf_reference_representing_authorized_wine_runner_root_directory) => Some(path_buf_reference_representing_authorized_wine_runner_root_directory),

        WineEngineAccessPolicy::ExecutableOnly => {
            eprintln!(
                "[bwrap-winer] NOTICE: Unrecognized Wine Runner layout. Mounting only the executable: {:?}. Use WINER_RO_BIND for additional dependencies.",
                resolved_wine_engine_representing_selected_execution_engine.path_buf_representing_canonicalized_wine_engine_executable
            );
            Some(&resolved_wine_engine_representing_selected_execution_engine.path_buf_representing_canonicalized_wine_engine_executable)
        }
    };

    if let Some(path_buf_reference_representing_authorized_wine_engine_mount_source) = option_representing_authorized_wine_engine_mount_source {
        vector_of_mount_specifications.push(MountSpecification {
                mount_specification_origin_representing_authorization_source:
                    MountSpecificationOrigin::WineEngineAutomaticAccess,
            path_buf_representing_host_source: path_buf_reference_representing_authorized_wine_engine_mount_source.clone(),
            path_buf_representing_container_destination: path_buf_reference_representing_authorized_wine_engine_mount_source.clone(),
            boolean_flag_indicating_readonly: true,
            boolean_flag_indicating_try_only: false,
            boolean_flag_indicating_host_directory_creation_allowed: false,
        });
    }

    // ==========================================
    // 用户自定义挂载：WINER_BIND 与 WINER_RO_BIND
    // ==========================================

    let string_representing_custom_binds_value = configuration_pyramid_representing_all_layers.resolve_configuration_value("WINER_BIND", "");
    if !string_representing_custom_binds_value.is_empty() {
        for string_slice_representing_raw_bind_pair in string_representing_custom_binds_value.split(',') {
            let string_slice_representing_trimmed_bind_pair = string_slice_representing_raw_bind_pair.trim();
            if string_slice_representing_trimmed_bind_pair.is_empty() { continue; }
            let vector_of_slices_representing_pair_split: Vec<&str> = string_slice_representing_trimmed_bind_pair.split(':').collect();
            let string_representing_raw_host_path = vector_of_slices_representing_pair_split[0].trim().to_string();

            if string_representing_raw_host_path.is_empty() {
                eprintln!("[bwrap-winer] CRITICAL ERROR: Invalid empty host path detected in WINER_BIND configuration.");
                std::process::exit(1);
            }

            let string_representing_raw_container_path = if vector_of_slices_representing_pair_split.len() > 1 {
                let string_slice_representing_trimmed_container = vector_of_slices_representing_pair_split[1].trim();
                if string_slice_representing_trimmed_container.is_empty() {
                    eprintln!("[bwrap-winer] CRITICAL ERROR: Invalid empty container path detected in WINER_BIND configuration.");
                    std::process::exit(1);
                }
                string_slice_representing_trimmed_container.to_string()
            } else {
                string_representing_raw_host_path.clone()
            };

            vector_of_mount_specifications.push(MountSpecification {
                mount_specification_origin_representing_authorization_source:
                    MountSpecificationOrigin::UserExplicitReadWriteMount,
                path_buf_representing_host_source: fs_absolute_path_secure(Path::new(&string_representing_raw_host_path)),
                path_buf_representing_container_destination:
                    resolve_explicit_container_mount_destination_or_terminate(
                        Path::new(&string_representing_raw_container_path),
                    ),
                boolean_flag_indicating_readonly: false,
                boolean_flag_indicating_try_only: false,
                boolean_flag_indicating_host_directory_creation_allowed: false,
            });
        }
    }

    let string_representing_custom_ro_binds_value = configuration_pyramid_representing_all_layers.resolve_configuration_value("WINER_RO_BIND", "");
    if !string_representing_custom_ro_binds_value.is_empty() {
        for string_slice_representing_raw_ro_bind_pair in string_representing_custom_ro_binds_value.split(',') {
            let string_slice_representing_trimmed_ro_bind_pair = string_slice_representing_raw_ro_bind_pair.trim();
            if string_slice_representing_trimmed_ro_bind_pair.is_empty() { continue; }
            let vector_of_slices_representing_pair_split: Vec<&str> = string_slice_representing_trimmed_ro_bind_pair.split(':').collect();
            let string_representing_raw_host_path = vector_of_slices_representing_pair_split[0].trim().to_string();

            if string_representing_raw_host_path.is_empty() {
                eprintln!("[bwrap-winer] CRITICAL ERROR: Invalid empty host path detected in WINER_RO_BIND configuration.");
                std::process::exit(1);
            }

            let string_representing_raw_container_path = if vector_of_slices_representing_pair_split.len() > 1 {
                let string_slice_representing_trimmed_container = vector_of_slices_representing_pair_split[1].trim();
                if string_slice_representing_trimmed_container.is_empty() {
                    eprintln!("[bwrap-winer] CRITICAL ERROR: Invalid empty container path detected in WINER_RO_BIND configuration.");
                    std::process::exit(1);
                }
                string_slice_representing_trimmed_container.to_string()
            } else {
                string_representing_raw_host_path.clone()
            };

            vector_of_mount_specifications.push(MountSpecification {
                mount_specification_origin_representing_authorization_source:
                    MountSpecificationOrigin::UserExplicitReadOnlyMount,
                path_buf_representing_host_source: fs_absolute_path_secure(Path::new(&string_representing_raw_host_path)),
                path_buf_representing_container_destination:
                    resolve_explicit_container_mount_destination_or_terminate(
                        Path::new(&string_representing_raw_container_path),
                    ),
                boolean_flag_indicating_readonly: true,
                boolean_flag_indicating_try_only: false,
                boolean_flag_indicating_host_directory_creation_allowed: false,
            });
        }
    }

    // ==========================================
    // 必备硬件/图形基础设施挂载 (Wayland, X11, Audio, Fonts, DBus, N卡)
    // ==========================================

    if let Ok(string_representing_wayland_display_value) = std::env::var("WAYLAND_DISPLAY") {
        if let Ok(string_representing_xdg_runtime_directory_value) = std::env::var("XDG_RUNTIME_DIR") {
            let path_buf_representing_wayland_socket = PathBuf::from(&string_representing_xdg_runtime_directory_value).join(&string_representing_wayland_display_value);
            vector_of_mount_specifications.push(MountSpecification {
                mount_specification_origin_representing_authorization_source:
                    MountSpecificationOrigin::HostRuntimeIntegration,
                path_buf_representing_host_source: path_buf_representing_wayland_socket.clone(),
                path_buf_representing_container_destination: path_buf_representing_wayland_socket,
                boolean_flag_indicating_readonly: false,
                boolean_flag_indicating_try_only: true,
                boolean_flag_indicating_host_directory_creation_allowed: false,
            });
        }
    }

    vector_of_mount_specifications.push(MountSpecification {
                mount_specification_origin_representing_authorization_source:
                    MountSpecificationOrigin::HostRuntimeIntegration,
        path_buf_representing_host_source: PathBuf::from("/tmp/.X11-unix"),
        path_buf_representing_container_destination: PathBuf::from("/tmp/.X11-unix"),
        boolean_flag_indicating_readonly: false,
        boolean_flag_indicating_try_only: true,
        boolean_flag_indicating_host_directory_creation_allowed: false,
    });

    if let Ok(string_representing_xdg_runtime_directory_value) = std::env::var("XDG_RUNTIME_DIR") {
        let path_buf_representing_xdg_runtime_directory = PathBuf::from(&string_representing_xdg_runtime_directory_value);
        let array_of_strings_representing_audio_and_dbus_sockets = ["pipewire-0", "pulse", "bus", "at-spi", "gvfs"];
        for string_slice_representing_socket_name in array_of_strings_representing_audio_and_dbus_sockets {
            let path_buf_representing_host_runtime_integration_path = path_buf_representing_xdg_runtime_directory.join(string_slice_representing_socket_name);
            vector_of_mount_specifications.push(MountSpecification {
                mount_specification_origin_representing_authorization_source:
                    MountSpecificationOrigin::HostRuntimeIntegration,
                path_buf_representing_host_source: path_buf_representing_host_runtime_integration_path.clone(),
                path_buf_representing_container_destination: path_buf_representing_host_runtime_integration_path,
                boolean_flag_indicating_readonly: false,
                boolean_flag_indicating_try_only: true,
                boolean_flag_indicating_host_directory_creation_allowed: false,
            });
        }
    }

    let array_of_strings_representing_vulkan_and_fonts_paths = [
        "/usr/share/vulkan", "/etc/vulkan", "/etc/fonts", "/usr/share/fonts", "/usr/local/share/fonts"
    ];
    for string_slice_representing_vulkan_or_font_integration_path in array_of_strings_representing_vulkan_and_fonts_paths {
        vector_of_mount_specifications.push(MountSpecification {
                mount_specification_origin_representing_authorization_source:
                    MountSpecificationOrigin::HostRuntimeIntegration,
            path_buf_representing_host_source: PathBuf::from(string_slice_representing_vulkan_or_font_integration_path),
            path_buf_representing_container_destination: PathBuf::from(string_slice_representing_vulkan_or_font_integration_path),
            boolean_flag_indicating_readonly: true,
            boolean_flag_indicating_try_only: true,
            boolean_flag_indicating_host_directory_creation_allowed: false,
        });
    }

    let path_buf_representing_user_fonts_directory = sandbox_context_representing_runtime_environment.path_buf_representing_host_home_directory.join(".local/share/fonts");
    vector_of_mount_specifications.push(MountSpecification {
                mount_specification_origin_representing_authorization_source:
                    MountSpecificationOrigin::HostRuntimeIntegration,
        path_buf_representing_host_source: path_buf_representing_user_fonts_directory.clone(),
        path_buf_representing_container_destination: path_buf_representing_user_fonts_directory,
        boolean_flag_indicating_readonly: true,
        boolean_flag_indicating_try_only: true,
        boolean_flag_indicating_host_directory_creation_allowed: false,
    });

    let array_of_strings_representing_dns_and_resolved_paths = [
        "/run/systemd/resolve", "/run/NetworkManager", "/run/resolvconf"
    ];
    for string_slice_representing_dns_path in array_of_strings_representing_dns_and_resolved_paths {
        vector_of_mount_specifications.push(MountSpecification {
                mount_specification_origin_representing_authorization_source:
                    MountSpecificationOrigin::HostRuntimeIntegration,
            path_buf_representing_host_source: PathBuf::from(string_slice_representing_dns_path),
            path_buf_representing_container_destination: PathBuf::from(string_slice_representing_dns_path),
            boolean_flag_indicating_readonly: true,
            boolean_flag_indicating_try_only: true,
            boolean_flag_indicating_host_directory_creation_allowed: false,
        });
    }

    let array_of_strings_representing_hardware_database_paths = [
        "/run/udev", "/etc/udev"
    ];
    for string_slice_representing_hardware_database_path in array_of_strings_representing_hardware_database_paths {
        vector_of_mount_specifications.push(MountSpecification {
                mount_specification_origin_representing_authorization_source:
                    MountSpecificationOrigin::HostRuntimeIntegration,
            path_buf_representing_host_source: PathBuf::from(string_slice_representing_hardware_database_path),
            path_buf_representing_container_destination: PathBuf::from(string_slice_representing_hardware_database_path),
            boolean_flag_indicating_readonly: true,
            boolean_flag_indicating_try_only: true,
            boolean_flag_indicating_host_directory_creation_allowed: false,
        });
    }

    if !sandbox_context_representing_runtime_environment.boolean_flag_indicating_full_device_passthrough_enabled {
        // 精细隔离模式下：自动收集显卡加速硬件节点
        if Path::new("/dev/dri").exists() {
            vector_of_mount_specifications.push(MountSpecification {
                mount_specification_origin_representing_authorization_source:
                    MountSpecificationOrigin::HostRuntimeIntegration,
                path_buf_representing_host_source: PathBuf::from("/dev/dri"),
                path_buf_representing_container_destination: PathBuf::from("/dev/dri"),
                boolean_flag_indicating_readonly: false,
                boolean_flag_indicating_try_only: true,
                boolean_flag_indicating_host_directory_creation_allowed: false,
            });
        }
    
        // 探测 N 卡设备节点
        for unsigned_integer_index_representing_nvidia_device_node in 0..10 {
            let path_buf_representing_nvidia_device_node = PathBuf::from(format!("/dev/nvidia{}", unsigned_integer_index_representing_nvidia_device_node));
            if path_buf_representing_nvidia_device_node.exists() {
                vector_of_mount_specifications.push(MountSpecification {
                mount_specification_origin_representing_authorization_source:
                    MountSpecificationOrigin::HostRuntimeIntegration,
                    path_buf_representing_host_source: path_buf_representing_nvidia_device_node.clone(),
                    path_buf_representing_container_destination: path_buf_representing_nvidia_device_node,
                    boolean_flag_indicating_readonly: false,
                    boolean_flag_indicating_try_only: true,
                    boolean_flag_indicating_host_directory_creation_allowed: false,
                });
            }
        }
    
        let array_of_strings_representing_nvidia_control_paths = [
            "/dev/nvidiactl", "/dev/nvidia-modeset", "/dev/nvidia-uvm", "/dev/nvidia-uvm-tools",
        ];
        for string_slice_representing_nvidia_control_path in array_of_strings_representing_nvidia_control_paths {
            let path_buf_representing_nvidia_control_path = PathBuf::from(string_slice_representing_nvidia_control_path);
            if path_buf_representing_nvidia_control_path.exists() {
                vector_of_mount_specifications.push(MountSpecification {
                mount_specification_origin_representing_authorization_source:
                    MountSpecificationOrigin::HostRuntimeIntegration,
                    path_buf_representing_host_source: path_buf_representing_nvidia_control_path.clone(),
                    path_buf_representing_container_destination: path_buf_representing_nvidia_control_path,
                    boolean_flag_indicating_readonly: false,
                    boolean_flag_indicating_try_only: true,
                    boolean_flag_indicating_host_directory_creation_allowed: false,
                });
            }
        }
    }


    // 所有挂载目的地必须先完成容器命名空间路径规范化，
    // 再进入保留目录边界检查及后续挂载验证阶段。
    for mount_specification_representing_candidate_mount in &mut vector_of_mount_specifications {
        mount_specification_representing_candidate_mount.path_buf_representing_container_destination =
            normalize_absolute_container_mount_destination(
                &mount_specification_representing_candidate_mount
                    .path_buf_representing_container_destination,
            )
            .unwrap_or_else(|io_error_representing_invalid_container_mount_destination| {
                eprintln!(
                    "[bwrap-winer] SECURITY BLOCK: Invalid mount destination {:?}. Authorization source: {:?}. Error: {}",
                    mount_specification_representing_candidate_mount
                        .path_buf_representing_container_destination,
                    mount_specification_representing_candidate_mount
                        .mount_specification_origin_representing_authorization_source,
                    io_error_representing_invalid_container_mount_destination,
                );
                std::process::exit(1);
            });
    }

    // 根据主目标挂载的显式授权来源判断临时运行空间是否启用。
    let boolean_flag_indicating_ephemeral_runtime_directory_enabled =
        primary_target_execution_plan_representing_resolved_sandbox_paths
            .option_representing_automatic_mount_specification_for_primary_target
            .as_ref()
            .is_some_and(|mount_specification_representing_candidate_mount| {
                mount_specification_representing_candidate_mount
                    .mount_specification_origin_representing_authorization_source
                    == MountSpecificationOrigin::PrimaryTargetEphemeralRelocation
            });

    if boolean_flag_indicating_ephemeral_runtime_directory_enabled {
        let mount_specification_representing_expected_primary_target_mount =
            primary_target_execution_plan_representing_resolved_sandbox_paths
                .option_representing_automatic_mount_specification_for_primary_target
                .as_ref()
                .expect("Ephemeral runtime requires a primary target mount");

        if let Err(string_slice_representing_ephemeral_runtime_mount_authorization_error) =
            validate_ephemeral_primary_target_mount_authorization(
                &vector_of_mount_specifications,
                mount_specification_representing_expected_primary_target_mount,
            )
        {
            eprintln!(
                "[bwrap-winer] SECURITY BLOCK: Invalid ephemeral runtime mount authorization: {}",
                string_slice_representing_ephemeral_runtime_mount_authorization_error,
            );
            std::process::exit(1);
        }

        for mount_specification_representing_candidate_mount in &vector_of_mount_specifications {
            if determine_if_mount_specification_conflicts_with_ephemeral_runtime_directory(
                mount_specification_representing_candidate_mount,
            ) {
                eprintln!(
                    "[bwrap-winer] SECURITY BLOCK: Mount destination {:?} overlaps the reserved ephemeral runtime directory {:?}. Authorization source: {:?}.",
                    mount_specification_representing_candidate_mount.path_buf_representing_container_destination,
                    ABSOLUTE_PATH_TO_EPHEMERAL_RUNTIME_DIRECTORY_INSIDE_SANDBOX,
                    mount_specification_representing_candidate_mount.mount_specification_origin_representing_authorization_source,
                );
                std::process::exit(1);
            }
        }
    }


    // 用户显式挂载不得对同一目的地表达互相矛盾的授权。
    if let Err(string_representing_conflicting_user_explicit_mount_authorization_error) =
        validate_user_explicit_mount_authorization_consistency(
            &vector_of_mount_specifications,
        )
    {
        eprintln!(
            "[bwrap-winer] SECURITY BLOCK: {}",
            string_representing_conflicting_user_explicit_mount_authorization_error,
        );
        std::process::exit(1);
    }


    // 用户显式父子挂载按照祖先优先的依赖顺序执行。
    reorder_user_explicit_mount_specifications_by_ancestor_dependencies(
        &mut vector_of_mount_specifications,
    );


    // 可选宿主运行环境集成不得改变用户显式挂载授权。
    vector_of_mount_specifications =
        suppress_optional_host_runtime_integration_mounts_overlapping_user_explicit_authorizations(
            vector_of_mount_specifications,
        );

    // 在所有授权边界检查完成后，消除不影响覆盖顺序的重复挂载。
    deduplicate_identical_mount_specifications_without_changing_overlay_order(
        vector_of_mount_specifications,
    )
}

// ==========================================
// 🩹 挂载点自愈引擎 (Mount Point Healer)
// ==========================================

pub fn resolve_and_heal_mounts(
    vector_of_mount_specifications: Vec<MountSpecification>,
    sandbox_context_representing_runtime_environment: &SandboxContext,
) -> (Vec<String>, Vec<MountSpecification>) {
    let mut hash_set_representing_all_needed_container_directories = std::collections::HashSet::new();
    let mut vector_of_verified_mount_specifications: Vec<MountSpecification> = Vec::new();

    for mount_specification_representing_candidate_mount in vector_of_mount_specifications {
        let result_representing_host_source_metadata =
            std::fs::metadata(
                &mount_specification_representing_candidate_mount.path_buf_representing_host_source,
            );

        let metadata_representing_host_mount_source =
            match result_representing_host_source_metadata {
                Ok(metadata_representing_resolved_host_mount_source) => metadata_representing_resolved_host_mount_source,

                Err(io_error_representing_mount_preparation_failure)
                    if io_error_representing_mount_preparation_failure.kind() == std::io::ErrorKind::NotFound
                        && mount_specification_representing_candidate_mount.boolean_flag_indicating_host_directory_creation_allowed =>
                {
                    let result_representing_created_source_metadata =
                        std::fs::create_dir_all(
                            &mount_specification_representing_candidate_mount.path_buf_representing_host_source,
                        )
                        .and_then(|_| {
                            std::fs::metadata(
                                &mount_specification_representing_candidate_mount.path_buf_representing_host_source,
                            )
                        });

                    match result_representing_created_source_metadata {
                        Ok(metadata_representing_resolved_host_mount_source) => metadata_representing_resolved_host_mount_source,
                        Err(io_error_representing_mount_preparation_failure) => {
                            eprintln!(
                                "[bwrap-winer] CRITICAL ERROR: Failed to create required mount source {:?}: {}",
                                mount_specification_representing_candidate_mount.path_buf_representing_host_source,
                                io_error_representing_mount_preparation_failure,
                            );
                            std::process::exit(1);
                        }
                    }
                }

                Err(io_error_representing_mount_preparation_failure) => {
                    if mount_specification_representing_candidate_mount.boolean_flag_indicating_try_only {
                        continue;
                    }

                    eprintln!(
                        "[bwrap-winer] CRITICAL ERROR: Required mount source unavailable {:?}: {}",
                        mount_specification_representing_candidate_mount.path_buf_representing_host_source,
                        io_error_representing_mount_preparation_failure,
                    );
                    std::process::exit(1);
                }
            };

        if let Err(io_error_representing_mount_preparation_failure) = ensure_mount_point_exists_in_sandbox_home(
            &mount_specification_representing_candidate_mount.path_buf_representing_host_source,
            &mount_specification_representing_candidate_mount.path_buf_representing_container_destination,
            &sandbox_context_representing_runtime_environment
                .path_buf_representing_host_home_directory,
            &sandbox_context_representing_runtime_environment
                .path_buf_representing_sandbox_home_directory,
        ) {
            if mount_specification_representing_candidate_mount.boolean_flag_indicating_try_only {
                eprintln!(
                    "[bwrap-winer] WARNING: Skipping optional mount with invalid destination {:?}: {}",
                    mount_specification_representing_candidate_mount.path_buf_representing_container_destination,
                    io_error_representing_mount_preparation_failure,
                );
                continue;
            }

            eprintln!(
                "[bwrap-winer] CRITICAL ERROR: Failed to prepare required mount destination {:?}: {}",
                mount_specification_representing_candidate_mount.path_buf_representing_container_destination,
                io_error_representing_mount_preparation_failure,
            );
            std::process::exit(1);
        }

        for string_representing_required_container_parent_directory in
            get_unique_non_system_parent_paths(
                &mount_specification_representing_candidate_mount.path_buf_representing_container_destination,
                metadata_representing_host_mount_source.is_dir(),
            )
        {
            hash_set_representing_all_needed_container_directories
                .insert(string_representing_required_container_parent_directory);
        }

        vector_of_verified_mount_specifications.push(mount_specification_representing_candidate_mount);
    }

    let mut vector_of_strings_representing_sorted_directories: Vec<String> = hash_set_representing_all_needed_container_directories.into_iter().collect();
    // 按路径深度排序，确保 bwrap 能够按顺序创建父级目录
    vector_of_strings_representing_sorted_directories.sort_by_key(|string_representing_container_directory_path| string_representing_container_directory_path.len());

    (vector_of_strings_representing_sorted_directories, vector_of_verified_mount_specifications)
}


#[cfg(test)]
mod automatic_resource_mount_tests {
    use super::*;

    const HOME: &str = "/home/test-user";
    const SANDBOX: &str =
        "/home/test-user/.local/share/bwrap-winer/sandboxes/test/sandbox_home";

    fn resolve(file: &str, depth: usize) -> Option<MountSpecification> {
        resolve_automatic_resource_mount(
            Path::new(file),
            depth,
            Path::new(HOME),
            Path::new(SANDBOX),
            false,
            MountSpecificationOrigin::PrimaryTargetAutomaticPenetration,
        )
    }

    fn assert_mount(file: &str, depth: usize, expected: &str, readonly: bool) {
        let mount = resolve(file, depth).unwrap();

        assert_eq!(
            mount.mount_specification_origin_representing_authorization_source,
            MountSpecificationOrigin::PrimaryTargetAutomaticPenetration,
        );


        assert_eq!(
            mount.path_buf_representing_host_source,
            PathBuf::from(expected),
        );

        assert_eq!(
            mount.path_buf_representing_container_destination,
            PathBuf::from(expected),
        );

        assert_eq!(
            mount.boolean_flag_indicating_readonly,
            readonly,
        );

        assert!(!mount.boolean_flag_indicating_host_directory_creation_allowed);
    }

    #[test]
    fn depth_zero_mounts_only_file_readonly() {
        assert_mount(
            "/mnt/games/example/game.exe",
            0,
            "/mnt/games/example/game.exe",
            true,
        );
    }

    #[test]
    fn depth_one_mounts_parent_readwrite() {
        assert_mount(
            "/mnt/games/example/game.exe",
            1,
            "/mnt/games/example",
            false,
        );
    }

    #[test]
    fn depth_two_mounts_grandparent_readwrite() {
        assert_mount(
            "/mnt/games/example/game.exe",
            2,
            "/mnt/games",
            false,
        );
    }

    #[test]
    fn penetration_stops_before_shared_directory() {
        assert_mount(
            "/mnt/games/example/game.exe",
            100,
            "/mnt/games",
            false,
        );
    }

    #[test]
    fn direct_home_file_remains_readonly() {
        assert_mount(
            "/home/test-user/setup.msi",
            1,
            "/home/test-user/setup.msi",
            true,
        );
    }

    #[test]
    fn direct_shared_directory_file_remains_readonly() {
        assert_mount(
            "/mnt/setup.msi",
            1,
            "/mnt/setup.msi",
            true,
        );
    }

    #[test]
    fn penetration_cannot_mount_home_ancestor() {
        assert_mount(
            "/home/other-user/game.exe",
            100,
            "/home/other-user",
            false,
        );
    }

    #[test]
    fn penetration_cannot_mount_sandbox_ancestor() {
        assert_mount(
            "/home/test-user/.local/share/bwrap-winer/runners/example/game.exe",
            100,
            "/home/test-user/.local/share/bwrap-winer/runners",
            false,
        );
    }

    #[test]
    fn sandbox_internal_file_requires_no_mount() {
        let file = format!("{SANDBOX}/.wine/drive_c/game.exe");
        assert!(resolve(&file, 100).is_none());
    }

    #[test]
    fn relative_resource_requires_no_mount() {
        assert!(resolve("./game.exe", 1).is_none());
    }

    #[test]
    fn secondary_resource_preserves_optional_mount_semantics() {
        let mount = resolve_automatic_resource_mount(
            Path::new("/mnt/games/setup.msi"),
            0,
            Path::new(HOME),
            Path::new(SANDBOX),
            true,
            MountSpecificationOrigin::SecondaryResourceAutomaticPenetration,
        ).unwrap();

        assert_eq!(
            mount.mount_specification_origin_representing_authorization_source,
            MountSpecificationOrigin::SecondaryResourceAutomaticPenetration,
        );

        assert!(mount.boolean_flag_indicating_try_only);
        assert!(mount.boolean_flag_indicating_readonly);
        assert!(!mount.boolean_flag_indicating_host_directory_creation_allowed);
    }

    #[test]
    fn primary_resource_preserves_required_mount_semantics() {
        let mount = resolve("/mnt/setup.msi", 1).unwrap();

        assert!(!mount.boolean_flag_indicating_try_only);
        assert!(mount.boolean_flag_indicating_readonly);
    }
}

#[cfg(test)]
mod ephemeral_runtime_mount_conflict_tests {
    use super::*;

    #[test]
    fn rejects_mount_destinations_covering_runtime_directory() {
        for destination in [
            "/",
            "/tmp",
            "/tmp/bwrap-winer",
            "/tmp/bwrap-winer/runtime",
        ] {
            assert!(
                determine_if_mount_destination_overlaps_ephemeral_runtime_directory(
                    Path::new(destination),
                ),
                "Expected conflict: {}",
                destination,
            );
        }
    }

    #[test]
    fn rejects_mount_destinations_inside_runtime_directory() {
        for destination in [
            "/tmp/bwrap-winer/runtime/setup.exe",
            "/tmp/bwrap-winer/runtime/resources",
            "/tmp/bwrap-winer/runtime/resources/data.bin",
        ] {
            assert!(
                determine_if_mount_destination_overlaps_ephemeral_runtime_directory(
                    Path::new(destination),
                ),
                "Expected conflict: {}",
                destination,
            );
        }
    }

    #[test]
    fn permits_unrelated_mount_destinations() {
        for destination in [
            "/tmp/.X11-unix",
            "/tmp/bwrap-winer/runtime-other",
            "/tmp/bwrap-winer/other",
            "/mnt/games",
            "/home/winer-test-user",
            "/usr",
        ] {
            assert!(
                !determine_if_mount_destination_overlaps_ephemeral_runtime_directory(
                    Path::new(destination),
                ),
                "Unexpected conflict: {}",
                destination,
            );
        }
    }
}

#[cfg(test)]
mod mount_specification_origin_authorization_tests {
    use super::*;

    fn build_test_mount_specification_with_explicit_origin(
        mount_specification_origin_representing_authorization_source:
            MountSpecificationOrigin,
        string_slice_representing_container_mount_destination: &str,
    ) -> MountSpecification {
        MountSpecification {
            mount_specification_origin_representing_authorization_source,

            path_buf_representing_host_source:
                PathBuf::from("/mnt/winer-test/setup.exe"),

            path_buf_representing_container_destination:
                PathBuf::from(
                    string_slice_representing_container_mount_destination,
                ),

            boolean_flag_indicating_readonly: true,
            boolean_flag_indicating_try_only: false,
            boolean_flag_indicating_host_directory_creation_allowed: false,
        }
    }

    #[test]
    fn primary_target_ephemeral_relocation_is_exempt_from_conflict_check() {
        let mount = build_test_mount_specification_with_explicit_origin(
            MountSpecificationOrigin::PrimaryTargetEphemeralRelocation,
            "/tmp/bwrap-winer/runtime/setup.exe",
        );

        assert!(
            !determine_if_mount_specification_conflicts_with_ephemeral_runtime_directory(
                &mount,
            )
        );
    }

    #[test]
    fn identical_user_mount_cannot_inherit_internal_authorization() {
        let authorized_mount =
            build_test_mount_specification_with_explicit_origin(
                MountSpecificationOrigin::PrimaryTargetEphemeralRelocation,
                "/tmp/bwrap-winer/runtime/setup.exe",
            );

        let mut unauthorized_mount = authorized_mount.clone();

        unauthorized_mount
            .mount_specification_origin_representing_authorization_source =
                MountSpecificationOrigin::UserExplicitReadOnlyMount;

        assert!(
            !determine_if_mount_specification_conflicts_with_ephemeral_runtime_directory(
                &authorized_mount,
            )
        );

        assert!(
            determine_if_mount_specification_conflicts_with_ephemeral_runtime_directory(
                &unauthorized_mount,
            )
        );
    }

    #[test]
    fn all_other_mount_origins_are_subject_to_reserved_directory_check() {
        for origin in [
            MountSpecificationOrigin::PrimaryTargetAutomaticPenetration,
            MountSpecificationOrigin::SecondaryResourceAutomaticPenetration,
            MountSpecificationOrigin::WineEngineAutomaticAccess,
            MountSpecificationOrigin::ExplicitWinePrefixAccess,
            MountSpecificationOrigin::UserExplicitReadWriteMount,
            MountSpecificationOrigin::UserExplicitReadOnlyMount,
            MountSpecificationOrigin::HostRuntimeIntegration,
        ] {
            for destination in [
                "/tmp",
                "/tmp/bwrap-winer",
                "/tmp/bwrap-winer/runtime",
                "/tmp/bwrap-winer/runtime/setup.exe",
            ] {
                let mount =
                    build_test_mount_specification_with_explicit_origin(
                        origin,
                        destination,
                    );

                assert!(
                    determine_if_mount_specification_conflicts_with_ephemeral_runtime_directory(
                        &mount,
                    ),
                    "Unexpected exemption: {:?}, {}",
                    origin,
                    destination,
                );
            }
        }
    }

    #[test]
    fn unrelated_mount_destinations_remain_permitted() {
        let mount = build_test_mount_specification_with_explicit_origin(
            MountSpecificationOrigin::UserExplicitReadOnlyMount,
            "/mnt/games/setup.exe",
        );

        assert!(
            !determine_if_mount_specification_conflicts_with_ephemeral_runtime_directory(
                &mount,
            )
        );
    }

    #[test]
    fn mount_authorization_is_independent_of_collection_order() {
        let authorized_mount =
            build_test_mount_specification_with_explicit_origin(
                MountSpecificationOrigin::PrimaryTargetEphemeralRelocation,
                "/tmp/bwrap-winer/runtime/setup.exe",
            );

        let unauthorized_mount =
            build_test_mount_specification_with_explicit_origin(
                MountSpecificationOrigin::UserExplicitReadOnlyMount,
                "/tmp/bwrap-winer/runtime/setup.exe",
            );

        for mounts in [
            vec![authorized_mount.clone(), unauthorized_mount.clone()],
            vec![unauthorized_mount.clone(), authorized_mount.clone()],
        ] {
            let conflicts: Vec<_> = mounts
                .iter()
                .filter(|mount| {
                    determine_if_mount_specification_conflicts_with_ephemeral_runtime_directory(
                        mount,
                    )
                })
                .collect();

            assert_eq!(conflicts.len(), 1);
            assert_eq!(conflicts[0], &unauthorized_mount);
        }
    }
}

#[cfg(test)]
mod independent_secondary_resource_mount_authorization_tests {
    use super::*;
    use crate::core_data_structures::SecondaryResourceArgumentOrigin;

    const HOST_HOME: &str = "/home/winer-test-user";

    const SANDBOX_HOME: &str =
        "/home/winer-test-user/.local/share/bwrap-winer/sandboxes/example/sandbox_home";

    fn build_discovered_secondary_resource_for_mount_authorization(
        string_slice_representing_host_resource_path: &str,
        secondary_resource_argument_origin_representing_argument_collection:
            SecondaryResourceArgumentOrigin,
        unsigned_integer_representing_argument_index_within_collection: usize,
    ) -> DiscoveredSecondaryResource {
        DiscoveredSecondaryResource {
            secondary_resource_argument_origin_representing_argument_collection,
            unsigned_integer_representing_argument_index_within_collection,

            string_representing_original_resource_argument:
                String::from(string_slice_representing_host_resource_path),

            path_buf_representing_canonicalized_host_resource_file:
                PathBuf::from(string_slice_representing_host_resource_path),
        }
    }

    fn collect_test_secondary_resource_mounts(
        resources: &[DiscoveredSecondaryResource],
        depth: usize,
    ) -> Vec<MountSpecification> {
        collect_automatic_mount_specifications_for_secondary_resources(
            resources,
            depth,
            Path::new(HOST_HOME),
            Path::new(SANDBOX_HOME),
        )
    }

    #[test]
    fn zero_penetration_authorizes_external_secondary_file_readonly() {
        let resource =
            build_discovered_secondary_resource_for_mount_authorization(
                "/mnt/downloads/setup.msi",
                SecondaryResourceArgumentOrigin::RemainingExecutionArgument,
                1,
            );

        let mounts = collect_test_secondary_resource_mounts(&[resource], 0);

        assert_eq!(mounts.len(), 1);

        let mount = &mounts[0];

        assert_eq!(
            mount.path_buf_representing_host_source,
            PathBuf::from("/mnt/downloads/setup.msi"),
        );

        assert_eq!(
            mount.path_buf_representing_container_destination,
            PathBuf::from("/mnt/downloads/setup.msi"),
        );

        assert!(mount.boolean_flag_indicating_readonly);
        assert!(mount.boolean_flag_indicating_try_only);
        assert!(!mount.boolean_flag_indicating_host_directory_creation_allowed);

        assert_eq!(
            mount.mount_specification_origin_representing_authorization_source,
            MountSpecificationOrigin::SecondaryResourceAutomaticPenetration,
        );
    }

    #[test]
    fn positive_penetration_authorizes_secondary_resource_parent() {
        let resource =
            build_discovered_secondary_resource_for_mount_authorization(
                "/mnt/downloads/setup.msi",
                SecondaryResourceArgumentOrigin::RemainingExecutionArgument,
                1,
            );

        let mounts = collect_test_secondary_resource_mounts(&[resource], 1);

        assert_eq!(mounts.len(), 1);

        assert_eq!(
            mounts[0].path_buf_representing_host_source,
            PathBuf::from("/mnt/downloads"),
        );

        assert!(!mounts[0].boolean_flag_indicating_readonly);
    }

    #[test]
    fn prefix_and_remaining_resources_receive_equivalent_authorization() {
        let prefix_resource =
            build_discovered_secondary_resource_for_mount_authorization(
                "/mnt/downloads/launcher.exe",
                SecondaryResourceArgumentOrigin::LauncherPrefixArgument,
                2,
            );

        let remaining_resource =
            build_discovered_secondary_resource_for_mount_authorization(
                "/mnt/downloads/launcher.exe",
                SecondaryResourceArgumentOrigin::RemainingExecutionArgument,
                0,
            );

        let mounts = collect_test_secondary_resource_mounts(
            &[prefix_resource, remaining_resource],
            0,
        );

        assert_eq!(mounts.len(), 2);
        assert_eq!(mounts[0], mounts[1]);
    }

    #[test]
    fn sandbox_internal_secondary_resource_requires_no_additional_mount() {
        let resource_path =
            format!("{}/.wine/drive_c/setup.msi", SANDBOX_HOME);

        let resource =
            build_discovered_secondary_resource_for_mount_authorization(
                &resource_path,
                SecondaryResourceArgumentOrigin::RemainingExecutionArgument,
                1,
            );

        let mounts = collect_test_secondary_resource_mounts(&[resource], 0);

        assert!(mounts.is_empty());
    }

    #[test]
    fn secondary_resource_penetration_respects_protected_home_boundary() {
        let resource_path = format!("{}/setup.msi", HOST_HOME);

        let resource =
            build_discovered_secondary_resource_for_mount_authorization(
                &resource_path,
                SecondaryResourceArgumentOrigin::RemainingExecutionArgument,
                1,
            );

        let mounts = collect_test_secondary_resource_mounts(&[resource], 3);

        assert_eq!(mounts.len(), 1);

        assert_eq!(
            mounts[0].path_buf_representing_host_source,
            PathBuf::from(resource_path),
        );

        assert!(mounts[0].boolean_flag_indicating_readonly);
    }

    #[test]
    fn empty_secondary_resource_collection_requires_no_mounts() {
        assert!(
            collect_test_secondary_resource_mounts(&[], 0).is_empty()
        );
    }
}

#[cfg(test)]
mod mount_specification_deduplication_tests {
    use super::*;

    fn build_test_mount_specification(
        source: &str,
        destination: &str,
    ) -> MountSpecification {
        MountSpecification {
            mount_specification_origin_representing_authorization_source:
                MountSpecificationOrigin::SecondaryResourceAutomaticPenetration,

            path_buf_representing_host_source:
                PathBuf::from(source),

            path_buf_representing_container_destination:
                PathBuf::from(destination),

            boolean_flag_indicating_readonly: true,

            boolean_flag_indicating_try_only: true,

            boolean_flag_indicating_host_directory_creation_allowed: false,
        }
    }

    #[test]
    fn preserves_empty_mount_collection() {
        assert!(
            deduplicate_identical_mount_specifications_without_changing_overlay_order(
                Vec::new(),
            ).is_empty()
        );
    }

    #[test]
    fn removes_consecutive_identical_mounts() {
        let mount = build_test_mount_specification(
            "/host/data.bin",
            "/resources/data.bin",
        );

        assert_eq!(
            deduplicate_identical_mount_specifications_without_changing_overlay_order(
                vec![mount.clone(), mount.clone(), mount.clone()],
            ),
            vec![mount],
        );
    }

    #[test]
    fn removes_duplicates_separated_by_unrelated_mounts() {
        let first = build_test_mount_specification(
            "/host/first.bin",
            "/resources/first.bin",
        );

        let second = build_test_mount_specification(
            "/host/second.bin",
            "/resources/second.bin",
        );

        assert_eq!(
            deduplicate_identical_mount_specifications_without_changing_overlay_order(
                vec![first.clone(), second.clone(), first.clone()],
            ),
            vec![first, second],
        );
    }

    #[test]
    fn preserves_mounts_with_different_authorization_origins() {
        let first = build_test_mount_specification(
            "/host/data.bin",
            "/resources/data.bin",
        );

        let mut second = first.clone();

        second.mount_specification_origin_representing_authorization_source =
            MountSpecificationOrigin::UserExplicitReadOnlyMount;

        assert_eq!(
            deduplicate_identical_mount_specifications_without_changing_overlay_order(
                vec![first.clone(), second.clone()],
            ),
            vec![first, second],
        );
    }

    #[test]
    fn preserves_mounts_with_different_access_permissions() {
        let first = build_test_mount_specification(
            "/host/data.bin",
            "/resources/data.bin",
        );

        let mut second = first.clone();
        second.boolean_flag_indicating_readonly = false;

        assert_eq!(
            deduplicate_identical_mount_specifications_without_changing_overlay_order(
                vec![first.clone(), second.clone()],
            ),
            vec![first, second],
        );
    }

    #[test]
    fn preserves_required_and_optional_mounts_independently() {
        let first = build_test_mount_specification(
            "/host/data.bin",
            "/resources/data.bin",
        );

        let mut second = first.clone();
        second.boolean_flag_indicating_try_only = false;

        assert_eq!(
            deduplicate_identical_mount_specifications_without_changing_overlay_order(
                vec![first.clone(), second.clone()],
            ),
            vec![first, second],
        );
    }

    #[test]
    fn preserves_different_host_directory_creation_policies() {
        let first = build_test_mount_specification(
            "/host/directory",
            "/resources/directory",
        );

        let mut second = first.clone();
        second.boolean_flag_indicating_host_directory_creation_allowed = true;

        assert_eq!(
            deduplicate_identical_mount_specifications_without_changing_overlay_order(
                vec![first.clone(), second.clone()],
            ),
            vec![first, second],
        );
    }

    #[test]
    fn preserves_different_sources_for_same_destination() {
        let first = build_test_mount_specification(
            "/host/first.bin",
            "/resources/data.bin",
        );

        let second = build_test_mount_specification(
            "/host/second.bin",
            "/resources/data.bin",
        );

        assert_eq!(
            deduplicate_identical_mount_specifications_without_changing_overlay_order(
                vec![first.clone(), second.clone(), first.clone()],
            ),
            vec![first.clone(), second, first],
        );
    }

    #[test]
    fn preserves_duplicate_after_intervening_ancestor_mount() {
        let file = build_test_mount_specification(
            "/host/data.bin",
            "/resources/data.bin",
        );

        let directory = build_test_mount_specification(
            "/other/directory",
            "/resources",
        );

        assert_eq!(
            deduplicate_identical_mount_specifications_without_changing_overlay_order(
                vec![file.clone(), directory.clone(), file.clone()],
            ),
            vec![file.clone(), directory, file],
        );
    }

    #[test]
    fn preserves_duplicate_after_intervening_descendant_mount() {
        let directory = build_test_mount_specification(
            "/host/directory",
            "/resources",
        );

        let file = build_test_mount_specification(
            "/other/data.bin",
            "/resources/data.bin",
        );

        assert_eq!(
            deduplicate_identical_mount_specifications_without_changing_overlay_order(
                vec![directory.clone(), file.clone(), directory.clone()],
            ),
            vec![directory.clone(), file, directory],
        );
    }

    #[test]
    fn destination_overlap_is_component_aware() {
        assert!(
            determine_if_container_mount_destinations_overlap(
                Path::new("/resources/data"),
                Path::new("/resources/data/file.bin"),
            )
        );

        assert!(
            !determine_if_container_mount_destinations_overlap(
                Path::new("/resources/data"),
                Path::new("/resources/database"),
            )
        );
    }
}

#[cfg(test)]
mod ephemeral_primary_target_mount_invariant_tests {
    use super::*;

    fn build_valid_ephemeral_primary_target_mount() -> MountSpecification {
        MountSpecification {
            mount_specification_origin_representing_authorization_source:
                MountSpecificationOrigin::PrimaryTargetEphemeralRelocation,

            path_buf_representing_host_source:
                PathBuf::from("/host/application.exe"),

            path_buf_representing_container_destination:
                PathBuf::from(
                    ABSOLUTE_PATH_TO_EPHEMERAL_RUNTIME_DIRECTORY_INSIDE_SANDBOX,
                ).join("application.exe"),

            boolean_flag_indicating_readonly: true,

            boolean_flag_indicating_try_only: false,

            boolean_flag_indicating_host_directory_creation_allowed: false,
        }
    }

    #[test]
    fn accepts_unique_matching_primary_target_mount() {
        let mount = build_valid_ephemeral_primary_target_mount();

        assert!(
            validate_ephemeral_primary_target_mount_authorization(
                &[mount.clone()],
                &mount,
            ).is_ok()
        );
    }

    #[test]
    fn rejects_missing_primary_target_mount() {
        let mount = build_valid_ephemeral_primary_target_mount();

        assert!(
            validate_ephemeral_primary_target_mount_authorization(
                &[],
                &mount,
            ).is_err()
        );
    }

    #[test]
    fn rejects_multiple_identical_primary_target_mounts() {
        let mount = build_valid_ephemeral_primary_target_mount();

        assert!(
            validate_ephemeral_primary_target_mount_authorization(
                &[mount.clone(), mount.clone()],
                &mount,
            ).is_err()
        );
    }

    #[test]
    fn rejects_primary_target_mount_with_different_source() {
        let expected = build_valid_ephemeral_primary_target_mount();
        let mut actual = expected.clone();

        actual.path_buf_representing_host_source =
            PathBuf::from("/host/other.exe");

        assert!(
            validate_ephemeral_primary_target_mount_authorization(
                &[actual],
                &expected,
            ).is_err()
        );
    }

    #[test]
    fn rejects_readwrite_primary_target_mount() {
        let mut mount = build_valid_ephemeral_primary_target_mount();

        mount.boolean_flag_indicating_readonly = false;

        assert!(
            validate_ephemeral_primary_target_mount_authorization(
                &[mount.clone()],
                &mount,
            ).is_err()
        );
    }

    #[test]
    fn rejects_optional_primary_target_mount() {
        let mut mount = build_valid_ephemeral_primary_target_mount();

        mount.boolean_flag_indicating_try_only = true;

        assert!(
            validate_ephemeral_primary_target_mount_authorization(
                &[mount.clone()],
                &mount,
            ).is_err()
        );
    }

    #[test]
    fn rejects_host_directory_creation_for_primary_target_mount() {
        let mut mount = build_valid_ephemeral_primary_target_mount();

        mount.boolean_flag_indicating_host_directory_creation_allowed = true;

        assert!(
            validate_ephemeral_primary_target_mount_authorization(
                &[mount.clone()],
                &mount,
            ).is_err()
        );
    }

    #[test]
    fn rejects_mount_over_ephemeral_runtime_directory_itself() {
        let mut mount = build_valid_ephemeral_primary_target_mount();

        mount.path_buf_representing_container_destination =
            PathBuf::from(
                ABSOLUTE_PATH_TO_EPHEMERAL_RUNTIME_DIRECTORY_INSIDE_SANDBOX,
            );

        assert!(
            validate_ephemeral_primary_target_mount_authorization(
                &[mount.clone()],
                &mount,
            ).is_err()
        );
    }

    #[test]
    fn rejects_primary_target_mount_outside_ephemeral_runtime_directory() {
        let mut mount = build_valid_ephemeral_primary_target_mount();

        mount.path_buf_representing_container_destination =
            PathBuf::from("/other/application.exe");

        assert!(
            validate_ephemeral_primary_target_mount_authorization(
                &[mount.clone()],
                &mount,
            ).is_err()
        );
    }

    #[test]
    fn rejects_primary_target_mount_in_nested_runtime_subdirectory() {
        let mut mount = build_valid_ephemeral_primary_target_mount();

        mount.path_buf_representing_container_destination =
            PathBuf::from(
                ABSOLUTE_PATH_TO_EPHEMERAL_RUNTIME_DIRECTORY_INSIDE_SANDBOX,
            ).join("nested/application.exe");

        assert!(
            validate_ephemeral_primary_target_mount_authorization(
                &[mount.clone()],
                &mount,
            ).is_err()
        );
    }
}

#[cfg(test)]
mod user_explicit_mount_authorization_consistency_tests {
    use super::*;

    fn build_test_explicit_mount(
        source: &str,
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
                PathBuf::from(source),

            path_buf_representing_container_destination:
                PathBuf::from(destination),

            boolean_flag_indicating_readonly: readonly,

            boolean_flag_indicating_try_only: false,

            boolean_flag_indicating_host_directory_creation_allowed: false,
        }
    }

    #[test]
    fn accepts_empty_mount_collection() {
        assert!(
            validate_user_explicit_mount_authorization_consistency(
                &[],
            ).is_ok()
        );
    }

    #[test]
    fn accepts_single_explicit_mount() {
        let mount = build_test_explicit_mount(
            "/host/game",
            "/game",
            true,
        );

        assert!(
            validate_user_explicit_mount_authorization_consistency(
                &[mount],
            ).is_ok()
        );
    }

    #[test]
    fn accepts_identical_explicit_mounts() {
        let mount = build_test_explicit_mount(
            "/host/game",
            "/game",
            true,
        );

        assert!(
            validate_user_explicit_mount_authorization_consistency(
                &[mount.clone(), mount],
            ).is_ok()
        );
    }

    #[test]
    fn rejects_conflicting_permissions_for_same_destination() {
        let readonly = build_test_explicit_mount(
            "/host/game",
            "/game",
            true,
        );

        let readwrite = build_test_explicit_mount(
            "/host/game",
            "/game",
            false,
        );

        assert!(
            validate_user_explicit_mount_authorization_consistency(
                &[readonly, readwrite],
            ).is_err()
        );
    }

    #[test]
    fn rejects_permission_conflict_independently_of_order() {
        let readonly = build_test_explicit_mount(
            "/host/game",
            "/game",
            true,
        );

        let readwrite = build_test_explicit_mount(
            "/host/game",
            "/game",
            false,
        );

        assert!(
            validate_user_explicit_mount_authorization_consistency(
                &[readwrite, readonly],
            ).is_err()
        );
    }

    #[test]
    fn rejects_conflicting_sources_for_same_destination() {
        let first = build_test_explicit_mount(
            "/host/first",
            "/game",
            true,
        );

        let second = build_test_explicit_mount(
            "/host/second",
            "/game",
            true,
        );

        assert!(
            validate_user_explicit_mount_authorization_consistency(
                &[first, second],
            ).is_err()
        );
    }

    #[test]
    fn rejects_conflicting_sources_and_permissions() {
        let first = build_test_explicit_mount(
            "/host/first",
            "/game",
            true,
        );

        let second = build_test_explicit_mount(
            "/host/second",
            "/game",
            false,
        );

        assert!(
            validate_user_explicit_mount_authorization_consistency(
                &[first, second],
            ).is_err()
        );
    }

    #[test]
    fn accepts_same_source_at_different_destinations() {
        let first = build_test_explicit_mount(
            "/host/game",
            "/game-readonly",
            true,
        );

        let second = build_test_explicit_mount(
            "/host/game",
            "/game-readwrite",
            false,
        );

        assert!(
            validate_user_explicit_mount_authorization_consistency(
                &[first, second],
            ).is_ok()
        );
    }

    #[test]
    fn accepts_nested_explicit_mount_destinations() {
        let parent = build_test_explicit_mount(
            "/host/game",
            "/game",
            true,
        );

        let child = build_test_explicit_mount(
            "/host/game/saves",
            "/game/saves",
            false,
        );

        assert!(
            validate_user_explicit_mount_authorization_consistency(
                &[parent.clone(), child.clone()],
            ).is_ok()
        );

        assert!(
            validate_user_explicit_mount_authorization_consistency(
                &[child, parent],
            ).is_ok()
        );
    }

    #[test]
    fn detects_conflicts_separated_by_unrelated_mounts() {
        let first = build_test_explicit_mount(
            "/host/game",
            "/game",
            true,
        );

        let unrelated = build_test_explicit_mount(
            "/host/data",
            "/data",
            true,
        );

        let conflicting = build_test_explicit_mount(
            "/host/game",
            "/game",
            false,
        );

        assert!(
            validate_user_explicit_mount_authorization_consistency(
                &[first, unrelated, conflicting],
            ).is_err()
        );
    }

    #[test]
    fn leaves_automatic_mount_conflicts_to_separate_policy() {
        let explicit = build_test_explicit_mount(
            "/host/game",
            "/game",
            true,
        );

        let mut automatic = build_test_explicit_mount(
            "/host/game",
            "/game",
            false,
        );

        automatic.mount_specification_origin_representing_authorization_source =
            MountSpecificationOrigin::SecondaryResourceAutomaticPenetration;

        assert!(
            validate_user_explicit_mount_authorization_consistency(
                &[explicit, automatic],
            ).is_ok()
        );
    }
}

#[cfg(test)]
mod user_explicit_mount_dependency_ordering_tests {
    use super::*;

    fn build_test_mount(
        destination: &str,
        origin: MountSpecificationOrigin,
    ) -> MountSpecification {
        MountSpecification {
            mount_specification_origin_representing_authorization_source:
                origin,

            path_buf_representing_host_source:
                PathBuf::from(destination),

            path_buf_representing_container_destination:
                PathBuf::from(destination),

            boolean_flag_indicating_readonly:
                origin != MountSpecificationOrigin::UserExplicitReadWriteMount,

            boolean_flag_indicating_try_only: false,

            boolean_flag_indicating_host_directory_creation_allowed: false,
        }
    }

    fn readonly_mount(destination: &str) -> MountSpecification {
        build_test_mount(
            destination,
            MountSpecificationOrigin::UserExplicitReadOnlyMount,
        )
    }

    fn readwrite_mount(destination: &str) -> MountSpecification {
        build_test_mount(
            destination,
            MountSpecificationOrigin::UserExplicitReadWriteMount,
        )
    }

    #[test]
    fn accepts_empty_mount_collection() {
        let mut mounts = Vec::new();

        reorder_user_explicit_mount_specifications_by_ancestor_dependencies(
            &mut mounts,
        );

        assert!(mounts.is_empty());
    }

    #[test]
    fn moves_parent_before_child() {
        let parent = readonly_mount("/game");
        let child = readwrite_mount("/game/saves");

        let mut mounts = vec![child.clone(), parent.clone()];

        reorder_user_explicit_mount_specifications_by_ancestor_dependencies(
            &mut mounts,
        );

        assert_eq!(mounts, vec![parent, child]);
    }

    #[test]
    fn preserves_already_correct_parent_child_order() {
        let parent = readonly_mount("/game");
        let child = readwrite_mount("/game/saves");

        let original = vec![parent, child];
        let mut mounts = original.clone();

        reorder_user_explicit_mount_specifications_by_ancestor_dependencies(
            &mut mounts,
        );

        assert_eq!(mounts, original);
    }

    #[test]
    fn resolves_multiple_levels_of_ancestor_dependencies() {
        let parent = readonly_mount("/game");
        let child = readwrite_mount("/game/saves");
        let grandchild = readonly_mount("/game/saves/archive");

        let mut mounts = vec![
            grandchild.clone(),
            child.clone(),
            parent.clone(),
        ];

        reorder_user_explicit_mount_specifications_by_ancestor_dependencies(
            &mut mounts,
        );

        assert_eq!(mounts, vec![parent, child, grandchild]);
    }

    #[test]
    fn preserves_unrelated_mount_order_when_no_dependencies_exist() {
        let original = vec![
            readonly_mount("/long/directory/path"),
            readwrite_mount("/short"),
            readonly_mount("/another/path"),
        ];

        let mut mounts = original.clone();

        reorder_user_explicit_mount_specifications_by_ancestor_dependencies(
            &mut mounts,
        );

        assert_eq!(mounts, original);
    }

    #[test]
    fn preserves_sibling_mount_order() {
        let parent = readonly_mount("/game");
        let first = readwrite_mount("/game/saves");
        let second = readwrite_mount("/game/cache");

        let mut mounts = vec![
            first.clone(),
            second.clone(),
            parent.clone(),
        ];

        reorder_user_explicit_mount_specifications_by_ancestor_dependencies(
            &mut mounts,
        );

        assert_eq!(mounts, vec![parent, first, second]);
    }

    #[test]
    fn does_not_treat_string_prefix_as_ancestor_dependency() {
        let original = vec![
            readwrite_mount("/database"),
            readonly_mount("/data"),
        ];

        let mut mounts = original.clone();

        reorder_user_explicit_mount_specifications_by_ancestor_dependencies(
            &mut mounts,
        );

        assert_eq!(mounts, original);
    }

    #[test]
    fn preserves_nonexplicit_mount_positions() {
        let engine = build_test_mount(
            "/runner",
            MountSpecificationOrigin::WineEngineAutomaticAccess,
        );

        let integration = build_test_mount(
            "/run/user/1000/bus",
            MountSpecificationOrigin::HostRuntimeIntegration,
        );

        let parent = readonly_mount("/game");
        let child = readwrite_mount("/game/saves");

        let mut mounts = vec![
            engine.clone(),
            child.clone(),
            integration.clone(),
            parent.clone(),
        ];

        reorder_user_explicit_mount_specifications_by_ancestor_dependencies(
            &mut mounts,
        );

        assert_eq!(
            mounts,
            vec![engine, parent, integration, child],
        );
    }

    #[test]
    fn preserves_identical_mounts_for_subsequent_deduplication() {
        let parent = readonly_mount("/game");
        let child = readwrite_mount("/game/saves");

        let mut mounts = vec![
            child.clone(),
            parent.clone(),
            parent.clone(),
        ];

        reorder_user_explicit_mount_specifications_by_ancestor_dependencies(
            &mut mounts,
        );

        assert_eq!(
            mounts,
            vec![parent.clone(), parent, child],
        );
    }

    #[test]
    fn repeated_ordering_is_idempotent() {
        let mut mounts = vec![
            readwrite_mount("/game/saves"),
            readonly_mount("/data"),
            readonly_mount("/game"),
        ];

        reorder_user_explicit_mount_specifications_by_ancestor_dependencies(
            &mut mounts,
        );

        let expected = mounts.clone();

        reorder_user_explicit_mount_specifications_by_ancestor_dependencies(
            &mut mounts,
        );

        assert_eq!(mounts, expected);
    }
}

#[cfg(test)]
mod host_runtime_integration_authorization_priority_tests {
    use super::*;

    fn build_test_mount(
        destination: &str,
        origin: MountSpecificationOrigin,
        try_only: bool,
    ) -> MountSpecification {
        MountSpecification {
            mount_specification_origin_representing_authorization_source:
                origin,

            path_buf_representing_host_source:
                PathBuf::from(destination),

            path_buf_representing_container_destination:
                PathBuf::from(destination),

            boolean_flag_indicating_readonly:
                origin == MountSpecificationOrigin::UserExplicitReadOnlyMount,

            boolean_flag_indicating_try_only: try_only,

            boolean_flag_indicating_host_directory_creation_allowed: false,
        }
    }

    fn explicit_mount(destination: &str) -> MountSpecification {
        build_test_mount(
            destination,
            MountSpecificationOrigin::UserExplicitReadOnlyMount,
            false,
        )
    }

    fn integration_mount(destination: &str) -> MountSpecification {
        build_test_mount(
            destination,
            MountSpecificationOrigin::HostRuntimeIntegration,
            true,
        )
    }

    #[test]
    fn preserves_empty_mount_collection() {
        assert!(
            suppress_optional_host_runtime_integration_mounts_overlapping_user_explicit_authorizations(
                Vec::new(),
            ).is_empty()
        );
    }

    #[test]
    fn preserves_integration_without_explicit_mounts() {
        let original = vec![
            integration_mount("/run/user/1000/bus"),
            integration_mount("/tmp/.X11-unix"),
        ];

        assert_eq!(
            suppress_optional_host_runtime_integration_mounts_overlapping_user_explicit_authorizations(
                original.clone(),
            ),
            original,
        );
    }

    #[test]
    fn suppresses_integration_at_same_destination() {
        let explicit = explicit_mount("/run/user/1000/bus");
        let integration = integration_mount("/run/user/1000/bus");

        assert_eq!(
            suppress_optional_host_runtime_integration_mounts_overlapping_user_explicit_authorizations(
                vec![explicit.clone(), integration],
            ),
            vec![explicit],
        );
    }

    #[test]
    fn suppresses_integration_inside_explicit_mount() {
        let explicit = explicit_mount("/run/user/1000");
        let integration = integration_mount("/run/user/1000/bus");

        assert_eq!(
            suppress_optional_host_runtime_integration_mounts_overlapping_user_explicit_authorizations(
                vec![explicit.clone(), integration],
            ),
            vec![explicit],
        );
    }

    #[test]
    fn suppresses_integration_ancestor_of_explicit_mount() {
        let explicit = explicit_mount("/tmp/.X11-unix/X0");
        let integration = integration_mount("/tmp/.X11-unix");

        assert_eq!(
            suppress_optional_host_runtime_integration_mounts_overlapping_user_explicit_authorizations(
                vec![explicit.clone(), integration],
            ),
            vec![explicit],
        );
    }

    #[test]
    fn preserves_unrelated_integration() {
        let original = vec![
            explicit_mount("/game"),
            integration_mount("/tmp/.X11-unix"),
        ];

        assert_eq!(
            suppress_optional_host_runtime_integration_mounts_overlapping_user_explicit_authorizations(
                original.clone(),
            ),
            original,
        );
    }

    #[test]
    fn suppression_is_independent_of_original_mount_order() {
        let explicit = explicit_mount("/run/user/1000");
        let integration = integration_mount("/run/user/1000/bus");

        assert_eq!(
            suppress_optional_host_runtime_integration_mounts_overlapping_user_explicit_authorizations(
                vec![integration, explicit.clone()],
            ),
            vec![explicit],
        );
    }

    #[test]
    fn preserves_required_host_runtime_integration_for_separate_validation() {
        let original = vec![
            explicit_mount("/run/user/1000"),
            build_test_mount(
                "/run/user/1000/bus",
                MountSpecificationOrigin::HostRuntimeIntegration,
                false,
            ),
        ];

        assert_eq!(
            suppress_optional_host_runtime_integration_mounts_overlapping_user_explicit_authorizations(
                original.clone(),
            ),
            original,
        );
    }

    #[test]
    fn preserves_other_automatic_mount_origins() {
        let original = vec![
            explicit_mount("/runner"),
            build_test_mount(
                "/runner",
                MountSpecificationOrigin::WineEngineAutomaticAccess,
                false,
            ),
            build_test_mount(
                "/runner/data",
                MountSpecificationOrigin::SecondaryResourceAutomaticPenetration,
                true,
            ),
        ];

        assert_eq!(
            suppress_optional_host_runtime_integration_mounts_overlapping_user_explicit_authorizations(
                original.clone(),
            ),
            original,
        );
    }

    #[test]
    fn uses_component_aware_path_overlap() {
        let original = vec![
            explicit_mount("/data"),
            integration_mount("/database"),
        ];

        assert_eq!(
            suppress_optional_host_runtime_integration_mounts_overlapping_user_explicit_authorizations(
                original.clone(),
            ),
            original,
        );
    }

    #[test]
    fn preserves_relative_order_of_remaining_mounts() {
        let first = integration_mount("/unrelated-first");
        let explicit = explicit_mount("/game");
        let overlapping = integration_mount("/game/socket");
        let last = integration_mount("/unrelated-last");

        assert_eq!(
            suppress_optional_host_runtime_integration_mounts_overlapping_user_explicit_authorizations(
                vec![
                    first.clone(),
                    explicit.clone(),
                    overlapping,
                    last.clone(),
                ],
            ),
            vec![first, explicit, last],
        );
    }
}
