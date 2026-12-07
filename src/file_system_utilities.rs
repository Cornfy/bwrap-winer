use std::io::Read;
use std::path::{Path, PathBuf};

// ==========================================
// 🛠️ 基础算法与通用工具 (Utility Functions)
// ==========================================

/// 使用 64 位 FNV-1a 非加密哈希算法对输入的字符串进行哈希处理。
pub fn calculate_fnv1a_64_bit_hash_of_string(string_slice_representing_hash_input: &str) -> String {
    let mut unsigned_64_bit_integer_representing_fnv1a_hash_value: u64 = 0xcbf29ce484222325;
    for byte_reference_representing_hash_input_byte in string_slice_representing_hash_input.as_bytes() {
        unsigned_64_bit_integer_representing_fnv1a_hash_value ^= *byte_reference_representing_hash_input_byte as u64;
        unsigned_64_bit_integer_representing_fnv1a_hash_value = unsigned_64_bit_integer_representing_fnv1a_hash_value.wrapping_mul(0x100000001b3);
    }
    let string_representing_full_hexadecimal_hash = format!("{:016x}", unsigned_64_bit_integer_representing_fnv1a_hash_value);
    // 截取前 7 位作为人类易读的短哈希
    string_representing_full_hexadecimal_hash[..7].to_string()
}

/// 将输入的文件路径进行特征化提取，过滤掉非字母数字字符，生成美观、人类可读的 Slug 字符串。
pub fn generate_slug_from_absolute_filesystem_path(path_slice_representing_filesystem_path_for_slug_generation: &Path) -> String {
    let string_representing_file_name_or_directory_name = path_slice_representing_filesystem_path_for_slug_generation
        .file_name()
        .map(|os_str_representing_filesystem_entry_name| os_str_representing_filesystem_entry_name.to_string_lossy().into_owned())
        .unwrap_or_else(|| String::from("sandbox"));

    // 若名称是以 .exe 结尾的 Windows 可执行文件，则剔除其后缀名
    let string_representing_cleaned_base_name = if string_representing_file_name_or_directory_name.to_lowercase().ends_with(".exe") {
        string_representing_file_name_or_directory_name[..string_representing_file_name_or_directory_name.len() - 4].to_string()
    } else {
        string_representing_file_name_or_directory_name
    };

    // 移除非字母数字字符，统一替换为横杠
    let mut string_representing_sanitized_slug = String::new();
    for character_representing_cleaned_base_name_codepoint in string_representing_cleaned_base_name.chars() {
        if character_representing_cleaned_base_name_codepoint.is_alphanumeric() {
            string_representing_sanitized_slug.push(character_representing_cleaned_base_name_codepoint);
        } else {
            string_representing_sanitized_slug.push('-');
        }
    }

    // 循环消除连续的多余横杠
    while string_representing_sanitized_slug.contains("--") {
        string_representing_sanitized_slug = string_representing_sanitized_slug.replace("--", "-");
    }

    string_representing_sanitized_slug.trim_matches('-').to_string()
}

/// 内存级波浪号展开器：在配置读取的最前端执行统一替换，确保流入程序内存的配置数据绝对化。
pub fn expand_tilde_in_configuration_value(string_representing_raw_value: String) -> String {
    if string_representing_raw_value == "~" {
        if let Some(os_string_representing_host_home_directory) = std::env::var_os("HOME") {
            return os_string_representing_host_home_directory.to_string_lossy().into_owned();
        }
    } else if string_representing_raw_value.starts_with("~/") {
        if let Some(os_string_representing_host_home_directory) = std::env::var_os("HOME") {
            let string_representing_host_home_directory = os_string_representing_host_home_directory.to_string_lossy().into_owned();
            return format!("{}{}", string_representing_host_home_directory, &string_representing_raw_value[1..]);
        }
    }
    string_representing_raw_value
}

/// 纯粹的绝对路径清洗器 (v0.3.0 精简版)：
/// 仅负责处理波浪号展开、相对路径转绝对路径、以及基础的规范化。
/// 注意：不再混入 $PATH 搜寻逻辑（搜寻逻辑已上移至目标探针引擎，以保持架构纯粹）。
pub fn fs_absolute_path_secure(path_slice_representing_input_filesystem_path: &Path) -> PathBuf {
    let mut path_buf_representing_tilde_expanded_filesystem_path = path_slice_representing_input_filesystem_path.to_path_buf();

    // 极简波浪号安全自愈器
    if path_slice_representing_input_filesystem_path.starts_with("~") {
        if let Some(os_string_representing_host_home_directory) = std::env::var_os("HOME") {
            let path_slice_representing_host_home_directory = Path::new(&os_string_representing_host_home_directory);
            if path_slice_representing_input_filesystem_path == Path::new("~") {
                path_buf_representing_tilde_expanded_filesystem_path = path_slice_representing_host_home_directory.to_path_buf();
            } else if let Ok(path_slice_representing_relative_home_subpath) = path_slice_representing_input_filesystem_path.strip_prefix("~/") {
                path_buf_representing_tilde_expanded_filesystem_path = path_slice_representing_host_home_directory.join(path_slice_representing_relative_home_subpath);
            }
        }
    }

    // 尝试直接规范化以解析所有符号链接
    if let Ok(path_buf_representing_canonicalized_filesystem_path) = std::fs::canonicalize(&path_buf_representing_tilde_expanded_filesystem_path) {
        return path_buf_representing_canonicalized_filesystem_path;
    } 
    
    // 如果文件不存在，强制进行绝对路径拼接
    if path_buf_representing_tilde_expanded_filesystem_path.is_absolute() {
        path_buf_representing_tilde_expanded_filesystem_path
    } else {
        if let Ok(path_buf_representing_current_working_directory) = std::env::current_dir() {
            path_buf_representing_current_working_directory.join(&path_buf_representing_tilde_expanded_filesystem_path)
        } else {
            path_buf_representing_tilde_expanded_filesystem_path
        }
    }
}


/// 独立规范化容器命名空间中的绝对目的路径。
/// 不查询宿主文件系统，不解析宿主符号链接。
/// 拒绝父级回溯，避免容器路径解析与授权检查产生歧义。
pub fn normalize_absolute_container_mount_destination(
    path_slice_representing_container_mount_destination: &Path,
) -> std::io::Result<PathBuf> {
    use std::io::{Error, ErrorKind};
    use std::path::Component;

    if !path_slice_representing_container_mount_destination.is_absolute() {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "Container mount destination must be absolute",
        ));
    }

    let mut path_buf_representing_normalized_container_destination =
        PathBuf::from("/");

    for component_representing_container_path in
        path_slice_representing_container_mount_destination.components()
    {
        match component_representing_container_path {
            Component::RootDir | Component::CurDir => {}

            Component::Normal(os_str_representing_normal_container_path_component) => {
                path_buf_representing_normalized_container_destination
                    .push(os_str_representing_normal_container_path_component);
            }

            Component::ParentDir | Component::Prefix(_) => {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    "Container mount destination contains a prohibited path component",
                ));
            }
        }
    }

    Ok(path_buf_representing_normalized_container_destination)
}

/// 将用户声明的容器目的路径转换为绝对路径并执行词法规范化。
/// 相对路径仍以宿主启动工作目录为基准，但不进行物理规范化。
pub fn resolve_container_mount_destination_without_host_canonicalization(
    path_slice_representing_raw_container_mount_destination: &Path,
) -> std::io::Result<PathBuf> {
    use std::io::{Error, ErrorKind};

    if path_slice_representing_raw_container_mount_destination
        .as_os_str()
        .is_empty()
    {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "Container mount destination cannot be empty",
        ));
    }

    let mut path_buf_representing_expanded_container_destination =
        path_slice_representing_raw_container_mount_destination.to_path_buf();

    if path_slice_representing_raw_container_mount_destination.starts_with("~") {
        let os_string_representing_home_directory =
            std::env::var_os("HOME").ok_or_else(|| {
                Error::new(
                    ErrorKind::NotFound,
                    "HOME is unavailable for container destination expansion",
                )
            })?;

        let path_buf_representing_home_directory =
            PathBuf::from(os_string_representing_home_directory);

        let path_slice_representing_relative_home_subpath =
            path_slice_representing_raw_container_mount_destination
                .strip_prefix("~")
                .map_err(|_| {
                    Error::new(
                        ErrorKind::InvalidInput,
                        "Invalid container destination home expansion",
                    )
                })?;

        path_buf_representing_expanded_container_destination =
            path_buf_representing_home_directory
                .join(path_slice_representing_relative_home_subpath);
    }

    if !path_buf_representing_expanded_container_destination.is_absolute() {
        path_buf_representing_expanded_container_destination =
            std::env::current_dir()?
                .join(path_buf_representing_expanded_container_destination);
    }

    normalize_absolute_container_mount_destination(
        &path_buf_representing_expanded_container_destination,
    )
}

/// 安全读取文件头部魔数，判定是否为原生 Linux ELF 二进制文件。
pub fn check_if_file_is_linux_native_elf(path_slice_representing_physical_file: &Path) -> bool {
    if let Ok(mut file_representing_target_executable) = std::fs::File::open(path_slice_representing_physical_file) {
        let mut array_of_bytes_representing_magic_number = [0u8; 4];
        if file_representing_target_executable.read(&mut array_of_bytes_representing_magic_number).is_ok() {
            return array_of_bytes_representing_magic_number == [0x7f, 0x45, 0x4c, 0x46]; // \x7fELF
        }
    }
    false
}

// ==========================================
// 📁 挂载与路径映射相关工具 (Mount Utilities)
// ==========================================

/// 宿主家目录自愈投影：确保挂载桩存在（不错误地把文件挂载源当成文件夹创建）。
pub fn ensure_mount_point_exists_in_sandbox_home(
    path_slice_representing_host_mount_source: &Path,
    path_slice_representing_container_mount_destination: &Path,
    path_slice_representing_host_home_directory: &Path,
    path_slice_representing_physical_sandbox_home_directory: &Path,
) -> std::io::Result<()> {
    // 只有挂载目的地位于虚拟 HOME 内，才需要持久化挂载点自愈。
    let Ok(path_slice_representing_mount_destination_subpath_within_virtual_home) =
        path_slice_representing_container_mount_destination
            .strip_prefix(path_slice_representing_host_home_directory)
    else {
        return Ok(());
    };

    let path_buf_representing_physical_target_mount_point =
        path_slice_representing_physical_sandbox_home_directory
            .join(path_slice_representing_mount_destination_subpath_within_virtual_home);

    // 挂载对象类型必须由宿主来源决定，而不是由容器目的地决定。
    let boolean_flag_indicating_mount_source_is_directory =
        std::fs::metadata(path_slice_representing_host_mount_source)?
            .is_dir();

    let path_slice_representing_directory_to_create =
        if boolean_flag_indicating_mount_source_is_directory {
            path_buf_representing_physical_target_mount_point.as_path()
        } else {
            path_buf_representing_physical_target_mount_point
                .parent()
                .ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "Mount destination has no parent directory",
                    )
                })?
        };

    // 禁止通过父级回溯或符号链接在持久化 HOME 之外创建目录。
    let path_slice_representing_relative_directory =
        path_slice_representing_directory_to_create
            .strip_prefix(path_slice_representing_physical_sandbox_home_directory)
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Mount point escapes sandbox home",
                )
            })?;

    let mut path_buf_representing_current_mount_point_directory =
        std::fs::canonicalize(path_slice_representing_physical_sandbox_home_directory)?;

    for component_representing_relative_directory in
        path_slice_representing_relative_directory.components()
    {
        match component_representing_relative_directory {
            std::path::Component::Normal(os_str_representing_relative_directory_component) => {
                path_buf_representing_current_mount_point_directory.push(os_str_representing_relative_directory_component);
            }
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Invalid mount point path component",
                ));
            }
        }

        match std::fs::symlink_metadata(
            &path_buf_representing_current_mount_point_directory,
        ) {
            Ok(metadata_representing_candidate_mount_point) if metadata_representing_candidate_mount_point.is_dir() => {}
            Ok(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Mount point contains a symlink or non-directory entry",
                ));
            }
            Err(io_error_representing_mount_point_inspection_failure) if io_error_representing_mount_point_inspection_failure.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(
                    &path_buf_representing_current_mount_point_directory,
                )?;
            }
            Err(io_error_representing_mount_point_inspection_failure) => return Err(io_error_representing_mount_point_inspection_failure),
        }
    }

    Ok(())
}

/// 路径自愈算法核心：解析出容器内目标挂载路径的所有非系统保留级父目录，用于 --dir 构建。
pub fn get_unique_non_system_parent_paths(
    path_slice_representing_container_mount_destination: &Path,
    boolean_flag_indicating_mount_source_is_directory: bool,
) -> Vec<String> {
    let mut vector_of_strings_representing_parent_paths = Vec::new();
    
    // 判定如果是物理套接字或文件，起始分析层级需跳过自身，进入其 parent 目录

    let mut path_buf_representing_current_candidate_parent_directory = if !boolean_flag_indicating_mount_source_is_directory {
        match path_slice_representing_container_mount_destination.parent() {
            Some(path_slice_representing_parent_directory) => path_slice_representing_parent_directory.to_path_buf(),
            None => return vector_of_strings_representing_parent_paths,
        }
    } else {
        path_slice_representing_container_mount_destination.to_path_buf()
    };

    while let Some(path_slice_representing_parent_directory) = path_buf_representing_current_candidate_parent_directory.parent() {
        let string_representing_parent_path = path_buf_representing_current_candidate_parent_directory.to_string_lossy().into_owned();
        if string_representing_parent_path == "/" || string_representing_parent_path.is_empty() {
            break;
        }

        let string_representing_parent_path_lowercase = string_representing_parent_path.to_lowercase();
        let boolean_flag_indicating_system_directory = 
            string_representing_parent_path_lowercase == "/usr" ||
            string_representing_parent_path_lowercase == "/etc" ||
            string_representing_parent_path_lowercase == "/sys" ||
            string_representing_parent_path_lowercase == "/proc" ||
            string_representing_parent_path_lowercase == "/dev" ||
            string_representing_parent_path_lowercase == "/tmp" ||
            string_representing_parent_path_lowercase == "/run" ||
            string_representing_parent_path_lowercase == "/var" ||
            string_representing_parent_path_lowercase == "/bin" ||
            string_representing_parent_path_lowercase == "/sbin" ||
            string_representing_parent_path_lowercase == "/lib" ||
            string_representing_parent_path_lowercase == "/lib64";

        if !boolean_flag_indicating_system_directory {
            vector_of_strings_representing_parent_paths.push(string_representing_parent_path);
        }
        path_buf_representing_current_candidate_parent_directory = path_slice_representing_parent_directory.to_path_buf();
    }

    vector_of_strings_representing_parent_paths.reverse();
    vector_of_strings_representing_parent_paths
}

/// 探测引擎：执行确定性回溯算法，从指定的 Wine 二进制路径智能推导出运行器(Runner)的根目录结构。
pub fn resolve_wine_runner_root_directory_from_binary_path(
    path_slice_representing_wine_binary: &Path
) -> Option<PathBuf> {
    let path_buf_representing_absolute_binary_path = fs_absolute_path_secure(path_slice_representing_wine_binary);
    let path_slice_representing_binary_directory = path_buf_representing_absolute_binary_path.parent()?;
    let string_representing_directory_name = path_slice_representing_binary_directory.file_name()?.to_string_lossy().to_lowercase();

    // 应对如 "bin" 或 "bin-arm64" 结构
    if string_representing_directory_name.starts_with("bin") {
        let path_slice_representing_candidate_root = path_slice_representing_binary_directory.parent()?;
        let string_representing_candidate_name = path_slice_representing_candidate_root.file_name()?.to_string_lossy().to_lowercase();
        
        // 进一步探测是否为 Proton 的 files 嵌套层
        if string_representing_candidate_name == "files" {
            Some(path_slice_representing_candidate_root.parent()?.to_path_buf())
        } else {
            Some(path_slice_representing_candidate_root.to_path_buf())
        }
    } else {
        // 退化至极简扁平打包布局
        Some(path_slice_representing_binary_directory.to_path_buf())
    }
}

#[cfg(test)]
mod mount_point_preparation_tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT_FIXTURE_ID: AtomicUsize = AtomicUsize::new(0);

    struct Fixture {
        root: PathBuf,
        host_home: PathBuf,
        sandbox_home: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let root = loop {
                let candidate = std::env::temp_dir().join(format!(
                    "bwrap-winer-mount-test-{}-{}",
                    std::process::id(),
                    NEXT_FIXTURE_ID.fetch_add(1, Ordering::Relaxed),
                ));

                match fs::create_dir(&candidate) {
                    Ok(()) => break candidate,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::AlreadyExists =>
                    {
                        continue;
                    }
                    Err(error) => panic!("{}", error),
                }
            };

            let host_home = root.join("host_home");
            let sandbox_home = root.join("sandbox_home");

            fs::create_dir(&host_home).unwrap();
            fs::create_dir(&sandbox_home).unwrap();

            Self {
                root,
                host_home,
                sandbox_home,
            }
        }

        fn prepare(
            &self,
            source: &Path,
            destination: &Path,
        ) -> std::io::Result<()> {
            ensure_mount_point_exists_in_sandbox_home(
                source,
                destination,
                &self.host_home,
                &self.sandbox_home,
            )
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn relocated_executable_does_not_pollute_persistent_home() {
        let fixture = Fixture::new();

        let source = fixture.host_home.join("Downloads/setup.exe");
        fs::create_dir_all(source.parent().unwrap()).unwrap();
        fs::write(&source, b"test executable").unwrap();

        fixture.prepare(
            &source,
            Path::new("/tmp/bwrap-winer/runtime/setup.exe"),
        ).unwrap();

        assert_eq!(
            fs::read_dir(&fixture.sandbox_home).unwrap().count(),
            0,
        );
    }

    #[test]
    fn file_mount_creates_destination_parent_only() {
        let fixture = Fixture::new();

        let source = fixture.root.join("source.exe");
        fs::write(&source, b"test executable").unwrap();

        let destination = fixture.host_home.join("Applications/game.exe");

        fixture.prepare(&source, &destination).unwrap();

        assert!(fixture.sandbox_home.join("Applications").is_dir());
        assert!(!fixture.sandbox_home.join("Applications/game.exe").exists());
    }

    #[test]
    fn directory_mount_creates_destination_directory() {
        let fixture = Fixture::new();

        let source = fixture.root.join("source_directory");
        fs::create_dir(&source).unwrap();

        let destination = fixture.host_home.join("Applications/Game");

        fixture.prepare(&source, &destination).unwrap();

        assert!(fixture.sandbox_home.join("Applications/Game").is_dir());
    }

    #[test]
    fn original_path_file_mount_preserves_existing_behavior() {
        let fixture = Fixture::new();

        let source = fixture.host_home.join("Downloads/game.exe");
        fs::create_dir_all(source.parent().unwrap()).unwrap();
        fs::write(&source, b"test executable").unwrap();

        fixture.prepare(&source, &source).unwrap();

        assert!(fixture.sandbox_home.join("Downloads").is_dir());
        assert!(!fixture.sandbox_home.join("Downloads/game.exe").exists());
    }

    #[test]
    fn mount_point_preparation_rejects_symlink_directory() {
        let fixture = Fixture::new();

        let outside_directory = fixture.root.join("outside");
        fs::create_dir(&outside_directory).unwrap();

        symlink(
            &outside_directory,
            fixture.sandbox_home.join("redirect"),
        ).unwrap();

        let source = fixture.root.join("source.exe");
        fs::write(&source, b"test executable").unwrap();

        let destination =
            fixture.host_home.join("redirect/unwanted/game.exe");

        assert!(fixture.prepare(&source, &destination).is_err());
        assert!(!outside_directory.join("unwanted").exists());
    }

    #[test]
    fn mount_point_preparation_rejects_parent_traversal() {
        let fixture = Fixture::new();

        let source = fixture.root.join("source.exe");
        fs::write(&source, b"test executable").unwrap();

        let destination =
            fixture.host_home.join("../unwanted/game.exe");

        assert!(fixture.prepare(&source, &destination).is_err());
        assert!(!fixture.root.join("unwanted").exists());
    }

    #[test]
    fn relocated_file_collects_only_destination_parent_directories() {
        assert_eq!(
            get_unique_non_system_parent_paths(
                Path::new("/tmp/bwrap-winer/runtime/setup.exe"),
                false,
            ),
            vec![
                String::from("/tmp/bwrap-winer"),
                String::from("/tmp/bwrap-winer/runtime"),
            ],
        );
    }

    #[test]
    fn relocated_directory_includes_destination_itself() {
        assert_eq!(
            get_unique_non_system_parent_paths(
                Path::new("/tmp/bwrap-winer/runtime/resources"),
                true,
            ),
            vec![
                String::from("/tmp/bwrap-winer"),
                String::from("/tmp/bwrap-winer/runtime"),
                String::from("/tmp/bwrap-winer/runtime/resources"),
            ],
        );
    }
}

#[cfg(test)]
mod container_mount_destination_normalization_tests {
    use super::*;

    #[test]
    fn preserves_normal_absolute_destination() {
        assert_eq!(
            normalize_absolute_container_mount_destination(
                Path::new("/mnt/application/data.bin"),
            ).unwrap(),
            PathBuf::from("/mnt/application/data.bin"),
        );
    }

    #[test]
    fn removes_repeated_separators_and_current_directory_components() {
        assert_eq!(
            normalize_absolute_container_mount_destination(
                Path::new("/tmp//bwrap-winer/./runtime///data.bin"),
            ).unwrap(),
            PathBuf::from("/tmp/bwrap-winer/runtime/data.bin"),
        );
    }

    #[test]
    fn rejects_parent_directory_traversal() {
        assert!(
            normalize_absolute_container_mount_destination(
                Path::new("/tmp/other/../bwrap-winer/runtime"),
            ).is_err()
        );
    }

    #[test]
    fn rejects_traversal_above_root() {
        assert!(
            normalize_absolute_container_mount_destination(
                Path::new("/../tmp"),
            ).is_err()
        );
    }

    #[test]
    fn rejects_relative_path_at_absolute_normalization_boundary() {
        assert!(
            normalize_absolute_container_mount_destination(
                Path::new("tmp/application"),
            ).is_err()
        );
    }

    #[test]
    fn preserves_root_for_subsequent_authorization_checks() {
        assert_eq!(
            normalize_absolute_container_mount_destination(
                Path::new("/"),
            ).unwrap(),
            PathBuf::from("/"),
        );
    }

    #[test]
    fn accepts_nonexistent_container_destination() {
        assert_eq!(
            resolve_container_mount_destination_without_host_canonicalization(
                Path::new("/winer-nonexistent-test-directory/data.bin"),
            ).unwrap(),
            PathBuf::from("/winer-nonexistent-test-directory/data.bin"),
        );
    }

    #[test]
    fn resolves_relative_destination_against_launch_directory() {
        assert_eq!(
            resolve_container_mount_destination_without_host_canonicalization(
                Path::new("./winer-test-destination"),
            ).unwrap(),
            std::env::current_dir()
                .unwrap()
                .join("winer-test-destination"),
        );
    }

    #[test]
    fn rejects_empty_destination() {
        assert!(
            resolve_container_mount_destination_without_host_canonicalization(
                Path::new(""),
            ).is_err()
        );
    }

    #[test]
    fn does_not_resolve_host_symbolic_links() {
        assert_eq!(
            resolve_container_mount_destination_without_host_canonicalization(
                Path::new("/proc/self/exe"),
            ).unwrap(),
            PathBuf::from("/proc/self/exe"),
        );
    }
}
