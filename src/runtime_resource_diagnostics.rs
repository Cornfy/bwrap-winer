use crate::core_data_structures::{
    MountSpecificationOrigin, PrimaryTargetExecutionPlan,
};

/// 临时运行空间启动前的低可用内存预警阈值。
const LOW_AVAILABLE_MEMORY_WARNING_THRESHOLD_IN_KIBIBYTES: u64 =
    512 * 1024;

/// 从 Linux 内存统计信息中提取可用内存。
/// 不使用 MemFree 替代 MemAvailable，避免错误估计可回收内存。
fn parse_available_memory_in_kibibytes(
    string_slice_representing_linux_memory_information: &str,
) -> Option<u64> {
    for string_slice_representing_linux_memory_information_line in string_slice_representing_linux_memory_information.lines() {
        let Some(string_slice_representing_raw_available_memory_fields) = string_slice_representing_linux_memory_information_line.strip_prefix("MemAvailable:") else {
            continue;
        };

        let mut iterator_of_available_memory_fields = string_slice_representing_raw_available_memory_fields.split_whitespace();

        let unsigned_64_bit_integer_representing_available_memory_in_kibibytes = iterator_of_available_memory_fields.next()?.parse::<u64>().ok()?;

        if iterator_of_available_memory_fields.next()? != "kB" || iterator_of_available_memory_fields.next().is_some() {
            return None;
        }

        return Some(unsigned_64_bit_integer_representing_available_memory_in_kibibytes);
    }

    None
}

/// 判断可用内存是否低于临时运行空间的预警阈值。
fn determine_if_available_memory_requires_warning(
    unsigned_64_bit_integer_representing_available_memory_in_kibibytes: u64,
) -> bool {
    unsigned_64_bit_integer_representing_available_memory_in_kibibytes
        < LOW_AVAILABLE_MEMORY_WARNING_THRESHOLD_IN_KIBIBYTES
}

/// 仅对实际启用了临时运行空间的执行规划进行非阻塞式资源预警。
/// 此检查不估算沙箱 tmpfs 的实际容量，也不改变执行授权。
pub fn warn_if_ephemeral_runtime_memory_pressure_is_high(
    primary_target_execution_plan_representing_resolved_sandbox_paths: &PrimaryTargetExecutionPlan,
) {
    let boolean_flag_indicating_ephemeral_runtime_directory_enabled =
        primary_target_execution_plan_representing_resolved_sandbox_paths
            .option_representing_automatic_mount_specification_for_primary_target
            .as_ref()
            .is_some_and(|mount_specification_representing_primary_target_mount| {
                mount_specification_representing_primary_target_mount
                    .mount_specification_origin_representing_authorization_source
                    == MountSpecificationOrigin::PrimaryTargetEphemeralRelocation
            });

    if !boolean_flag_indicating_ephemeral_runtime_directory_enabled {
        return;
    }

    let Ok(string_representing_linux_memory_information) =
        std::fs::read_to_string("/proc/meminfo")
    else {
        return;
    };

    let Some(unsigned_64_bit_integer_representing_available_memory_in_kibibytes) =
        parse_available_memory_in_kibibytes(&string_representing_linux_memory_information)
    else {
        return;
    };

    if determine_if_available_memory_requires_warning(
        unsigned_64_bit_integer_representing_available_memory_in_kibibytes,
    ) {
        eprintln!(
            "[bwrap-winer] WARNING: Low available host memory ({} MiB). The ephemeral runtime uses tmpfs. Temporary file writes may fail under memory or storage pressure. This is not a measurement of available tmpfs capacity. Continuing execution.",
            unsigned_64_bit_integer_representing_available_memory_in_kibibytes / 1024,
        );
    }
}


#[cfg(test)]
mod runtime_resource_diagnostics_tests {
    use super::*;

    #[test]
    fn parses_available_memory() {
        let string_representing_test_linux_memory_information = [
            "MemTotal:       8192000 kB",
            "MemFree:         128000 kB",
            "MemAvailable:   2048000 kB",
        ].join(&char::from(10).to_string());

        assert_eq!(
            parse_available_memory_in_kibibytes(&string_representing_test_linux_memory_information),
            Some(2048000),
        );
    }

    #[test]
    fn does_not_substitute_free_memory() {
        assert_eq!(
            parse_available_memory_in_kibibytes("MemFree: 128000 kB"),
            None,
        );
    }

    #[test]
    fn rejects_invalid_numeric_value() {
        assert_eq!(
            parse_available_memory_in_kibibytes("MemAvailable: invalid kB"),
            None,
        );
    }

    #[test]
    fn rejects_missing_value() {
        assert_eq!(
            parse_available_memory_in_kibibytes("MemAvailable:"),
            None,
        );
    }

    #[test]
    fn rejects_missing_unit() {
        assert_eq!(
            parse_available_memory_in_kibibytes("MemAvailable: 512"),
            None,
        );
    }

    #[test]
    fn rejects_unexpected_unit() {
        assert_eq!(
            parse_available_memory_in_kibibytes("MemAvailable: 512 MB"),
            None,
        );
    }

    #[test]
    fn rejects_unexpected_trailing_fields() {
        assert_eq!(
            parse_available_memory_in_kibibytes("MemAvailable: 512 kB invalid"),
            None,
        );
    }

    #[test]
    fn accepts_zero_available_memory() {
        assert_eq!(
            parse_available_memory_in_kibibytes("MemAvailable: 0 kB"),
            Some(0),
        );
    }

    #[test]
    fn warns_below_threshold() {
        assert!(
            determine_if_available_memory_requires_warning(
                512 * 1024 - 1,
            )
        );
    }

    #[test]
    fn warns_when_no_memory_is_available() {
        assert!(
            determine_if_available_memory_requires_warning(0)
        );
    }

    #[test]
    fn does_not_warn_at_threshold() {
        assert!(
            !determine_if_available_memory_requires_warning(
                512 * 1024,
            )
        );
    }

    #[test]
    fn does_not_warn_above_threshold() {
        assert!(
            !determine_if_available_memory_requires_warning(
                1024 * 1024,
            )
        );
    }
}
