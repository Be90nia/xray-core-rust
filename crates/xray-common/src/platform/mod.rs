//! 平台相关工具
//!
//! 对应 Go 版本 `common/platform` 包，提供配置路径、资源路径和环境标志。

pub mod env;
pub mod filesystem;
pub mod splice;

use std::{path::PathBuf, sync::LazyLock};

use self::env::EnvFlag;

/// Go `platform.ConfigLocation`。
static CONFIG_LOCATION: LazyLock<EnvFlag> = LazyLock::new(|| EnvFlag::new("xray.location.config"));

/// Go `platform.ConfdirLocation`。
static CONFDIR_LOCATION: LazyLock<EnvFlag> =
    LazyLock::new(|| EnvFlag::new("xray.location.confdir"));

/// Go `platform.AssetLocation`。
static ASSET_LOCATION: LazyLock<EnvFlag> = LazyLock::new(|| EnvFlag::new("xray.location.asset"));

/// 进程级 env 读写的测试互斥锁。
///
/// env 是进程全局：`platform::filesystem` 的用例会临时写 `XRAY_LOCATION_ASSET`
/// /`XRAY_LOCATION_CERT`，`platform::tests` 需读同一批键。两侧共用本锁，
/// 写窗口与读窗口才互斥——否则读侧会读到写侧的临时目录（并行测试 ⇒ 偶发红）。
/// `parking_lot` 锁无毒化：持锁用例 panic 后锁仍可继续使用。
#[cfg(test)]
pub(crate) static ENV_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

/// Go `getExecutableDir`：可执行文件所在目录，取不到时空串。
fn executable_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(std::path::Path::to_path_buf))
        .unwrap_or_default()
}

/// 默认配置文件完整路径（Go `GetConfigurationPath`）。
///
/// `xray.location.config`（或 `XRAY_LOCATION_CONFIG`）目录下的 `config.json`，
/// 未设置时回退可执行文件同目录。
pub fn get_configuration_path() -> PathBuf {
    let dir = CONFIG_LOCATION.get_value_os().map_or_else(executable_dir, PathBuf::from);
    dir.join("config.json")
}

/// conf 目录（Go `GetConfDirPath`）：`xray.location.confdir`，未设置返回 `None`。
pub fn get_confdir_path() -> Option<PathBuf> {
    CONFDIR_LOCATION.get_value_os().map(PathBuf::from)
}

/// 资源目录（Go `GetAssetLocation` 的目录部分）：`xray.location.asset`
/// 未设置时回退可执行文件同目录。
pub fn get_resource_path() -> PathBuf {
    ASSET_LOCATION.get_value_os().map_or_else(executable_dir, PathBuf::from)
}

/// 资源文件完整路径（Go `GetAssetLocation(file)`，windows.go:13）：资源目录 + `file`。
///
/// 与 Go 一致地每次调用现读环境变量（Go 每次 `NewEnvFlag(...)` 新建、不缓存）。
fn asset_env_dir() -> PathBuf {
    EnvFlag::new("xray.location.asset").get_value_os().map_or_else(executable_dir, PathBuf::from)
}

/// 资源文件完整路径（Go `GetAssetLocation(file)`）。
///
/// Windows（Go windows.go:13）：直接资源目录 + `file`。
#[cfg(windows)]
pub fn get_asset_location(file: &str) -> PathBuf {
    asset_env_dir().join(file)
}

/// 资源文件完整路径（Go `GetAssetLocation(file)`，others.go:16）。
///
/// 非 Windows：依次探测资源目录、`/usr/local/share/xray`、
/// `/usr/share/xray`、`/opt/share/xray`，返回首个存在的路径；
/// 均不存在时返回资源目录拼接结果（由调用方报错）。
#[cfg(not(windows))]
pub fn get_asset_location(file: &str) -> PathBuf {
    let def = asset_env_dir().join(file);
    for p in [
        def.clone(),
        std::path::Path::new("/usr/local/share/xray").join(file),
        std::path::Path::new("/usr/share/xray").join(file),
        std::path::Path::new("/opt/share/xray").join(file),
    ] {
        if p.exists() {
            return p;
        }
    }
    def
}

/// geodata 资源目录（`geoip.dat`/`geosite.dat` 所在目录）。
///
/// Go `GetAssetLocation(file)` 按文件逐个探测（others.go:15-32）；而 geodata
/// loader 在加载期才拼文件名，故这里按目录探测：候选目录下存在任一 `.dat`
/// 文件即采用，全不命中回落 env/exe 目录（由加载方报错）。
/// Windows：env/exe 目录之外补 **exe 目录的父目录**——v2rayN 宿主布局
/// `bin/xray/xray.exe` + `bin/*.dat`（exe 目录无 dat、父目录有），缺这层
/// 探测 = dns 段 geosite 规则整体拒启（2026-11-16 实测）。
pub fn get_asset_dir() -> PathBuf {
    let base = asset_env_dir();
    #[cfg(windows)]
    {
        let parent = base.parent().map(PathBuf::from);
        let mut candidates = vec![base.clone()];
        if let Some(p) = parent {
            candidates.push(p);
        }
        first_geodata_dir(&candidates).cloned().unwrap_or(base)
    }
    #[cfg(not(windows))]
    {
        let candidates = [
            base.clone(),
            PathBuf::from("/usr/local/share/xray"),
            PathBuf::from("/usr/share/xray"),
            PathBuf::from("/opt/share/xray"),
        ];
        first_geodata_dir(&candidates).cloned().unwrap_or(base)
    }
}

/// 目录下是否存在 geodata 文件（目录级探测，等价 Go 按文件 `os.Stat`）。
fn has_geodata_file(dir: &std::path::Path) -> bool {
    dir.join("geoip.dat").is_file() || dir.join("geosite.dat").is_file()
}

/// geodata 候选目录（按优先级，供按文件解析用）。
fn geodata_candidate_dirs() -> Vec<PathBuf> {
    let base = asset_env_dir();
    #[cfg(windows)]
    {
        let mut dirs = vec![base.clone()];
        // v2rayN 布局 `bin/xray/xray.exe` + `bin/*.dat`（同 `get_asset_dir`）。
        if let Some(parent) = base.parent() {
            dirs.push(parent.to_path_buf());
        }
        dirs
    }
    #[cfg(not(windows))]
    {
        vec![
            base,
            PathBuf::from("/usr/local/share/xray"),
            PathBuf::from("/usr/share/xray"),
            PathBuf::from("/opt/share/xray"),
        ]
    }
}

/// 按文件名逐文件解析 geodata 资产路径（GH #419，对齐 Go
/// `GetAssetLocation(file)`）：候选目录顺序固定，返回首个真实存在的文件；
/// 都不存在时回落 env/exe 目录拼接结果（由调用方报错）。
pub fn get_geodata_asset_location(file: &str) -> PathBuf {
    let base = asset_env_dir();
    for dir in geodata_candidate_dirs() {
        let p = dir.join(file);
        if p.is_file() {
            return p;
        }
    }
    base.join(file)
}

/// 目录是否属于平台 geodata 候选目录（env/exe 目录 + 共享目录；见
/// [`geodata_candidate_dirs`]）。
///
/// GH #419：判定只看候选目录本身，**不看当前有哪些 `.dat` 存在**——
/// `get_asset_dir()` 会因文件下载/删除而漂移，用它比较会让同一默认
/// loader 在不同时刻走不同分支（先按目录、下载后又按目录拼接），写盘
/// 目录与随后读取目录不一致。
fn is_geodata_candidate_dir(dir: &std::path::Path) -> bool {
    geodata_candidate_dirs().iter().any(|d| d == dir)
}

/// 解析 geodata 文件路径：注入的自定义目录原样使用；平台候选目录
/// （`get_asset_dir()` 的取值恒属候选集）走按文件回退解析（GH #419）。
pub fn resolve_geodata_file(datadir: &std::path::Path, file: &str) -> PathBuf {
    if is_geodata_candidate_dir(datadir) {
        get_geodata_asset_location(file)
    } else {
        datadir.join(file)
    }
}

/// 首个含 geodata 文件的候选目录（探测顺序即优先级）。
fn first_geodata_dir(candidates: &[PathBuf]) -> Option<&PathBuf> {
    candidates.iter().find(|d| has_geodata_file(d))
}

/// 证书文件完整路径（Go `GetCertLocation(file)`，windows.go:19 / others.go:38）：
/// 证书目录 + `file`，每次调用现读环境变量。
pub fn get_cert_location(file: &str) -> PathBuf {
    EnvFlag::new("xray.location.cert")
        .get_value_os()
        .map_or_else(executable_dir, PathBuf::from)
        .join(file)
}

/// JSON 严格模式（Go `UseStrictJSON`）：`xray.json.strict` == "true" 时
/// 跳过注释剥离，按严格 RFC 8259 解析。默认 false（宽松，兼容人写注释配置）。
///
/// Go 侧是包级 var（`infra/conf/serial/builder.go:22` 启动时算一次），故这里
/// 同样只解析一次——缓存是**该消费点**的 Go 语义（[`EnvFlag`] 本身每次现读）。
pub fn use_strict_json() -> bool {
    static STRICT: LazyLock<bool> =
        LazyLock::new(|| EnvFlag::new("xray.json.strict").get_value_as_bool());
    *STRICT
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configuration_path_defaults_to_exe_dir_config_json() {
        // env 是进程全局：并行用例会临时写 `XRAY_LOCATION_CONFIG`，持共享锁读。
        let _g = ENV_LOCK.lock();
        // env 未设置时回退 exe 目录（测试环境 current_exe 是测试二进制目录）
        assert_eq!(get_configuration_path(), executable_dir().join("config.json"));
    }

    /// bd 6lw8w：`get_configuration_path` 每次现读 env（Go `GetConfigurationPath`
    /// 每次 `NewEnvFlag`，不缓存）。
    #[test]
    fn configuration_path_re_reads_env_each_call() {
        let _g = ENV_LOCK.lock();

        const NAME: &str = "xray.location.config";
        const ALT: &str = "XRAY_LOCATION_CONFIG";
        let saved = (std::env::var_os(NAME), std::env::var_os(ALT));
        struct Restore(Option<std::ffi::OsString>, Option<std::ffi::OsString>);
        impl Drop for Restore {
            fn drop(&mut self) {
                // SAFETY: 测试持进程级 env 锁串行化写窗口
                unsafe {
                    match self.0.take() {
                        Some(v) => std::env::set_var(NAME, v),
                        None => std::env::remove_var(NAME),
                    }
                    match self.1.take() {
                        Some(v) => std::env::set_var(ALT, v),
                        None => std::env::remove_var(ALT),
                    }
                }
            }
        }
        // SAFETY: 同上；先落到干净态，避免宿主环境干扰断言
        unsafe {
            std::env::remove_var(NAME);
            std::env::remove_var(ALT);
        }
        let _restore = Restore(saved.0, saved.1);

        // SAFETY: 测试持进程级 env 锁串行化写窗口
        unsafe { std::env::set_var(ALT, "first-dir") };
        assert_eq!(get_configuration_path(), PathBuf::from("first-dir").join("config.json"));

        // 改值后再读必须变（首查缓存实现会停在 first-dir）。
        // SAFETY: 同上
        unsafe { std::env::set_var(ALT, "second-dir") };
        assert_eq!(get_configuration_path(), PathBuf::from("second-dir").join("config.json"));
    }

    #[test]
    fn confdir_unset_is_none() {
        // 测试进程通常未设置该 env；已设置时跳过断言
        if std::env::var("xray.location.confdir").is_err()
            && std::env::var("XRAY_LOCATION_CONFDIR").is_err()
        {
            assert!(get_confdir_path().is_none());
        }
    }

    #[test]
    fn asset_dir_probe_requires_geodata_file() {
        let dir = std::env::temp_dir().join(format!("xray-asset-probe-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(!has_geodata_file(&dir), "empty dir must not be a geodata dir");
        std::fs::write(dir.join("geoip.dat"), b"x").unwrap();
        assert!(has_geodata_file(&dir), "dir with geoip.dat must be detected");
        std::fs::remove_file(dir.join("geoip.dat")).unwrap();
        std::fs::write(dir.join("geosite.dat"), b"x").unwrap();
        assert!(has_geodata_file(&dir), "dir with geosite.dat must be detected");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// 候选目录按顺序探测，取首个含 .dat 的目录（Go others.go:15-32 顺序语义）。
    #[test]
    fn first_geodata_dir_picks_first_candidate_with_dat() {
        let root = std::env::temp_dir().join(format!("xray-asset-order-{}", std::process::id()));
        let empty = root.join("empty");
        let with = root.join("with");
        std::fs::create_dir_all(&empty).unwrap();
        std::fs::create_dir_all(&with).unwrap();
        std::fs::write(with.join("geosite.dat"), b"x").unwrap();

        let candidates = vec![empty.clone(), with.clone(), root.join("missing")];
        assert_eq!(first_geodata_dir(&candidates), Some(&with));
        let none: Vec<PathBuf> = vec![empty.clone()];
        assert_eq!(first_geodata_dir(&none), None, "no .dat → no candidate");
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// 无 env 且共享路径无 .dat 时回落 exe 目录（DNS 侧原回退 cwd 的回归锚点）。
    #[test]
    fn asset_dir_defaults_to_env_or_exe_dir() {
        // env 是进程全局：`platform::filesystem` 的用例会临时写
        // `XRAY_LOCATION_ASSET`。持共享锁读，避免读到写侧的临时目录。
        let _g = ENV_LOCK.lock();
        if std::env::var("xray.location.asset").is_err()
            && std::env::var("XRAY_LOCATION_ASSET").is_err()
        {
            #[cfg(not(windows))]
            let probe_hit = ["/usr/local/share/xray", "/usr/share/xray", "/opt/share/xray"]
                .iter()
                .any(|d| has_geodata_file(std::path::Path::new(d)));
            #[cfg(windows)]
            let probe_hit = false;
            if !probe_hit {
                assert_eq!(get_asset_dir(), executable_dir());
            }
        }
    }

    /// GH #419：按文件解析（Go GetAssetLocation）+ 独立 env 优先级，两文件可
    /// 落在不同候选目录。
    #[test]
    fn geodata_asset_location_resolves_per_file() {
        let _g = ENV_LOCK.lock();
        const NAME: &str = "xray.location.asset";
        const ALT: &str = "XRAY_LOCATION_ASSET";
        let saved = (std::env::var_os(NAME), std::env::var_os(ALT));
        struct Restore(Option<std::ffi::OsString>, Option<std::ffi::OsString>);
        impl Drop for Restore {
            fn drop(&mut self) {
                // SAFETY: 测试持进程级 env 锁
                unsafe {
                    match self.0.take() {
                        Some(v) => std::env::set_var(NAME, v),
                        None => std::env::remove_var(NAME),
                    }
                    match self.1.take() {
                        Some(v) => std::env::set_var(ALT, v),
                        None => std::env::remove_var(ALT),
                    }
                }
            }
        }
        let root = std::env::temp_dir().join(format!("xray-per-file-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let first = root.join("child");
        std::fs::create_dir_all(&first).unwrap();
        std::fs::write(first.join("geoip.dat"), b"x").unwrap();
        #[cfg(windows)]
        {
            // Windows 候选 = env 目录 + 父目录（v2rayN 布局）
            std::fs::write(root.join("geosite.dat"), b"y").unwrap();
        }
        #[cfg(not(windows))]
        {
            std::fs::write(first.join("geosite.dat"), b"y").unwrap();
        }
        // SAFETY: 持 env 锁
        unsafe {
            std::env::remove_var(NAME);
            std::env::set_var(ALT, first.to_str().unwrap());
        }
        let _restore = Restore(saved.0, saved.1);
        let dir = get_asset_dir();
        assert_eq!(dir, first, "first candidate with any dat");
        assert_eq!(resolve_geodata_file(&dir, "geoip.dat"), first.join("geoip.dat"));
        #[cfg(windows)]
        assert_eq!(
            resolve_geodata_file(&dir, "geosite.dat"),
            root.join("geosite.dat"),
            "per-file fallback to second candidate"
        );
        #[cfg(not(windows))]
        assert_eq!(resolve_geodata_file(&dir, "geosite.dat"), first.join("geosite.dat"));
        // 自定义目录不走全局回退
        let custom = root.join("custom");
        std::fs::create_dir_all(&custom).unwrap();
        assert_eq!(resolve_geodata_file(&custom, "geosite.dat"), custom.join("geosite.dat"));
        assert!(!is_geodata_candidate_dir(&custom));

        // GH #419 稳定性：候选目录（env/exe）即使此刻没有任何 .dat，也保持按文件
        // 解析（旧实现 `datadir == get_asset_dir()` 会因父/共享目录出现文件而漂移）。
        #[cfg(windows)]
        {
            let empty = root.join("empty");
            std::fs::create_dir_all(&empty).unwrap();
            // SAFETY: 持 env 锁
            unsafe { std::env::set_var(ALT, empty.to_str().unwrap()) };
            assert_eq!(get_asset_dir(), root, "parent has geosite.dat → get_asset_dir drifts");
            assert_eq!(
                resolve_geodata_file(&empty, "geosite.dat"),
                root.join("geosite.dat"),
                "candidate dir must resolve per file even when get_asset_dir() drifted"
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn strict_json_defaults_false() {
        if std::env::var("xray.json.strict").is_err() && std::env::var("XRAY_JSON_STRICT").is_err()
        {
            assert!(!use_strict_json());
        }
    }
}
