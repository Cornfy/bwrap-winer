mod core_data_structures;
mod file_system_utilities;
mod configuration_management;
mod target_resolution_engine;
mod sandbox_mount_pipeline;
mod process_execution_builder;
mod execution_path_planning;
mod runtime_resource_diagnostics;

// 引入我们将要在其他模块中定义的核心组件
use core_data_structures::SandboxContext;
use configuration_management::{
    resolve_host_environment_base_paths,
    resolve_sandbox_data_root_directory,
    load_configuration_hierarchy,
};
use target_resolution_engine::{
    parse_target_executable_and_remaining_arguments_from_cli,
    resolve_sandbox_identity,
    resolve_wine_engine,
    resolve_target_executable_and_validate_via_multi_arg_scanner,
};
use execution_path_planning::resolve_primary_target_execution_plan;
use sandbox_mount_pipeline::{
    collect_mount_specifications,
    resolve_and_heal_mounts,
};
use process_execution_builder::{
    assemble_bubblewrap_arguments_and_execute_process_replacement,
    handle_help_command_if_needed,
    handle_version_command_if_needed,
    handle_list_command_if_needed,
};

fn main() {
    // 1. 获取用户从命令行输入的原始参数切片
    let vector_of_strings_representing_command_line_arguments: Vec<String> = std::env::args().skip(1).collect();

    // 2. 基础命令行短路命令拦截 (Version & Help)
    handle_version_command_if_needed(&vector_of_strings_representing_command_line_arguments);

    handle_help_command_if_needed(&vector_of_strings_representing_command_line_arguments);

    // 3. 解析宿主环境与配置存储基础路径
    let (path_buf_representing_host_home_directory, string_representing_host_username, path_buf_representing_global_config_root) = 
        resolve_host_environment_base_paths();

    let path_buf_representing_sandbox_data_root_directory = resolve_sandbox_data_root_directory(
        &path_buf_representing_host_home_directory,
        &path_buf_representing_global_config_root,
    );

    handle_list_command_if_needed(
        &vector_of_strings_representing_command_line_arguments,
        &path_buf_representing_sandbox_data_root_directory,
    );

    // 4. 初步提取可能的自定义 Wine 引擎路径与原始输入参数
    let (option_representing_cli_custom_wine_path, vector_of_strings_representing_raw_target_and_arguments) = 
        parse_target_executable_and_remaining_arguments_from_cli(&vector_of_strings_representing_command_line_arguments);

    // 5. 根据原始输入或环境变量，解析出绝对唯一的沙箱身份标识 (WINER_ID)
    let string_representing_derived_sandbox_identifier = resolve_sandbox_identity(
        &vector_of_strings_representing_raw_target_and_arguments,
        &path_buf_representing_global_config_root,
    );

    // 6. 装载 5 层配置金字塔
    let configuration_pyramid_representing_all_layers = load_configuration_hierarchy(
        &path_buf_representing_global_config_root,
        &path_buf_representing_sandbox_data_root_directory,
        &string_representing_derived_sandbox_identifier,
    );

    // 7. 实例化不可变的运行时上下文 (Sandbox Context)
    // 严格结算布尔型配置；任何非法生效值均在创建沙箱目录前终止执行。
    let closure_resolving_boolean_configuration_value_or_terminating =
        |string_slice_representing_configuration_key: &str,
         boolean_flag_representing_default_value: bool| {
            configuration_pyramid_representing_all_layers
                .resolve_boolean_configuration_value(
                    string_slice_representing_configuration_key,
                    boolean_flag_representing_default_value,
                )
                .unwrap_or_else(|string_representing_invalid_boolean_configuration_error| {
                    eprintln!(
                        "[bwrap-winer] CRITICAL ERROR: {}",
                        string_representing_invalid_boolean_configuration_error,
                    );
                    std::process::exit(1);
                })
        };

    let boolean_flag_indicating_network_enabled =
        closure_resolving_boolean_configuration_value_or_terminating("WINER_NET", true);

    let boolean_flag_indicating_pid_sharing_enabled =
        closure_resolving_boolean_configuration_value_or_terminating("WINER_SHARE_PID", true);

    let boolean_flag_indicating_ipc_sharing_enabled =
        closure_resolving_boolean_configuration_value_or_terminating("WINER_IPC", true);

    let boolean_flag_indicating_full_device_passthrough_enabled =
        closure_resolving_boolean_configuration_value_or_terminating("WINER_DEV", true);

    let boolean_flag_indicating_gamemode_enabled =
        closure_resolving_boolean_configuration_value_or_terminating("WINER_GAMEMODE", false);

    let sandbox_context_representing_runtime_environment = SandboxContext {
        string_representing_derived_sandbox_identifier: string_representing_derived_sandbox_identifier.clone(),
        path_buf_representing_host_home_directory,
        string_representing_host_username,
        path_buf_representing_sandbox_home_directory: path_buf_representing_sandbox_data_root_directory.join(&string_representing_derived_sandbox_identifier).join("sandbox_home"),
        
        // 存入结算后的布尔值
        boolean_flag_indicating_network_enabled,
        boolean_flag_indicating_pid_sharing_enabled,
        boolean_flag_indicating_ipc_sharing_enabled,
        boolean_flag_indicating_full_device_passthrough_enabled,
        boolean_flag_indicating_gamemode_enabled,
        
        configuration_pyramid_representing_all_layers,
    };

    // 统一结算 Wine 引擎，供扫描、挂载和执行阶段共享。
    let resolved_wine_engine_representing_selected_execution_engine = resolve_wine_engine(
        &sandbox_context_representing_runtime_environment,
        &option_representing_cli_custom_wine_path,
    );

    // 8. 确保沙箱持久化目录存在
    sandbox_context_representing_runtime_environment.ensure_sandbox_root_and_home_directories_exist();

    // =========================================================================
    // v0.3.0 核心管线重构：多参数扫描、分类、安全门禁与组装
    // =========================================================================

    // 9. [核心] 执行多参数物理实体探针扫描与意图结算
    let mut target_specification_representing_validated_execution = resolve_target_executable_and_validate_via_multi_arg_scanner(
        vector_of_strings_representing_raw_target_and_arguments,
        &sandbox_context_representing_runtime_environment,
        &resolved_wine_engine_representing_selected_execution_engine,
    );

    // 统一结算主目标在沙箱内部的执行参数及工作目录。
    let primary_target_execution_plan_representing_resolved_sandbox_paths =
        resolve_primary_target_execution_plan(
            &sandbox_context_representing_runtime_environment,
            &target_specification_representing_validated_execution,
        );

    // 10. [核心] 通过通用安全门禁生成穿透挂载清单
    let vector_of_mount_specifications = collect_mount_specifications(
        &sandbox_context_representing_runtime_environment,
        &target_specification_representing_validated_execution,
        &primary_target_execution_plan_representing_resolved_sandbox_paths,
        &resolved_wine_engine_representing_selected_execution_engine,
    );

    // 11. 执行宿主物理自愈，剔除无效挂载
    let (vector_of_strings_representing_sorted_directories_to_create, vector_of_verified_mount_specifications) = 
        resolve_and_heal_mounts(
            vector_of_mount_specifications,
            &sandbox_context_representing_runtime_environment,
        );



    // 验证最终挂载覆盖关系不会破坏必要执行资源。
    if let Err(string_representing_required_execution_resource_inconsistency) =
        crate::execution_path_planning::validate_required_execution_resource_consistency(
            &sandbox_context_representing_runtime_environment,
            &primary_target_execution_plan_representing_resolved_sandbox_paths,
            &resolved_wine_engine_representing_selected_execution_engine,
            &vector_of_verified_mount_specifications,
        )
    {
        eprintln!(
            "[bwrap-winer] SECURITY BLOCK: Required execution resource inconsistency: {}",
            string_representing_required_execution_resource_inconsistency,
        );

        std::process::exit(1);
    }

    // 根据通过预检的挂载规格，完成次级资源执行参数投影。
    crate::execution_path_planning::project_secondary_resource_arguments_into_sandbox(
        &sandbox_context_representing_runtime_environment,
        &mut target_specification_representing_validated_execution,
        &vector_of_verified_mount_specifications,
    );


    // 对临时运行空间进行启动前资源预警，不改变执行授权。
    runtime_resource_diagnostics::warn_if_ephemeral_runtime_memory_pressure_is_high(
        &primary_target_execution_plan_representing_resolved_sandbox_paths,
    );

    // 12. 组装最终容器指令并执行进程替换 (Execve)
    assemble_bubblewrap_arguments_and_execute_process_replacement(
        sandbox_context_representing_runtime_environment,
        target_specification_representing_validated_execution,
        primary_target_execution_plan_representing_resolved_sandbox_paths,
        vector_of_strings_representing_sorted_directories_to_create,
        vector_of_verified_mount_specifications,
        resolved_wine_engine_representing_selected_execution_engine,
    );
}
