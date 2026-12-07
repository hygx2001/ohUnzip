use crate::config::{AppConfig, LogLevel};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock};

const MAX_LOG_BYTES: u64 = 10 * 1024 * 1024;

static ENABLED: AtomicBool = AtomicBool::new(false);
static MAX_LEVEL: AtomicU8 = AtomicU8::new(3); // Info
static SINK: OnceLock<Mutex<LogSink>> = OnceLock::new();

struct LogSink {
    path: Option<PathBuf>,
    file: Option<File>,
    written_bytes: u64,
}

impl LogSink {
    fn new() -> Self {
        Self {
            path: None,
            file: None,
            written_bytes: 0,
        }
    }

    fn close(&mut self) {
        if let Some(mut f) = self.file.take() {
            let _ = f.flush();
        }
        self.written_bytes = 0;
    }

    fn ensure_open(&mut self, path: &Path) -> Option<&mut File> {
        if self.path.as_deref() != Some(path) {
            self.close();
            self.path = Some(path.to_path_buf());
        }

        if self.file.is_some() && self.written_bytes >= MAX_LOG_BYTES {
            self.close();
            rotate_log_file(path);
        }

        if self.file.is_none() {
            if let Some(parent) = path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if let Ok(meta) = fs::metadata(path) {
                if meta.len() >= MAX_LOG_BYTES {
                    rotate_log_file(path);
                }
            }
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .ok()?;
            self.written_bytes = file.metadata().map(|m| m.len()).unwrap_or(0);
            self.file = Some(file);
        }

        self.file.as_mut()
    }
}

fn rotate_log_file(path: &Path) {
    let backup = PathBuf::from(format!("{}.1", path.display()));
    let _ = fs::remove_file(&backup);
    let _ = fs::rename(path, &backup);
}

fn sink() -> &'static Mutex<LogSink> {
    SINK.get_or_init(|| Mutex::new(LogSink::new()))
}

/// Returns the log file path alongside `config.json` (portable dir or `%APPDATA%\OhUnzip`).
pub fn log_file_path() -> PathBuf {
    AppConfig::config_file_path()
        .parent()
        .map(|p| p.join("ohunzip.log"))
        .unwrap_or_else(|| PathBuf::from("ohunzip.log"))
}

/// Applies the user's logging settings immediately at runtime.
pub fn configure(enabled: bool, level: LogLevel) {
    MAX_LEVEL.store(level.priority(), Ordering::Relaxed);
    ENABLED.store(enabled, Ordering::Relaxed);

    if enabled {
        let path = log_file_path();
        write_line_to_path(
            &path,
            LogLevel::Info,
            "logger",
            format_args!(
                "程序日志已启用 (level={}, path={})",
                level.label(),
                path.display()
            ),
        );
    } else if let Ok(mut guard) = sink().lock() {
        guard.close();
    }
}

#[inline]
pub fn is_enabled(level: LogLevel) -> bool {
    ENABLED.load(Ordering::Relaxed) && level.priority() <= MAX_LEVEL.load(Ordering::Relaxed)
}

pub fn write_log(level: LogLevel, target: &str, args: fmt::Arguments<'_>) {
    if !is_enabled(level) {
        return;
    }
    let path = log_file_path();
    write_line_to_path(&path, level, target, args);
}

fn write_line_to_path(path: &Path, level: LogLevel, target: &str, args: fmt::Arguments<'_>) {
    let line = format!(
        "[{}] [{:<5}] [{}] {}\n",
        local_timestamp(),
        level.label(),
        target,
        args
    );
    if let Ok(mut guard) = sink().lock() {
        let len = line.len() as u64;
        if let Some(file) = guard.ensure_open(path) {
            if file.write_all(line.as_bytes()).is_ok() {
                let _ = file.flush();
                guard.written_bytes = guard.written_bytes.saturating_add(len);
            }
        }
    }
}

#[cfg(windows)]
fn local_timestamp() -> String {
    #[repr(C)]
    struct SystemTimeWin {
        year: u16,
        month: u16,
        day_of_week: u16,
        day: u16,
        hour: u16,
        minute: u16,
        second: u16,
        milliseconds: u16,
    }

    unsafe extern "system" {
        fn GetLocalTime(lpSystemTime: *mut SystemTimeWin);
    }

    let mut st = SystemTimeWin {
        year: 0,
        month: 0,
        day_of_week: 0,
        day: 0,
        hour: 0,
        minute: 0,
        second: 0,
        milliseconds: 0,
    };
    unsafe {
        GetLocalTime(&mut st);
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03}",
        st.year, st.month, st.day, st.hour, st.minute, st.second, st.milliseconds
    )
}

#[cfg(not(windows))]
fn local_timestamp() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{secs}")
}

macro_rules! log_debug {
    ($target:expr, $($arg:tt)+) => {
        if $crate::logger::is_enabled($crate::config::LogLevel::Debug) {
            $crate::logger::write_log($crate::config::LogLevel::Debug, $target, format_args!($($arg)+));
        }
    };
}

macro_rules! log_info {
    ($target:expr, $($arg:tt)+) => {
        if $crate::logger::is_enabled($crate::config::LogLevel::Info) {
            $crate::logger::write_log($crate::config::LogLevel::Info, $target, format_args!($($arg)+));
        }
    };
}

macro_rules! log_warn {
    ($target:expr, $($arg:tt)+) => {
        if $crate::logger::is_enabled($crate::config::LogLevel::Warn) {
            $crate::logger::write_log($crate::config::LogLevel::Warn, $target, format_args!($($arg)+));
        }
    };
}

macro_rules! log_error {
    ($target:expr, $($arg:tt)+) => {
        if $crate::logger::is_enabled($crate::config::LogLevel::Error) {
            $crate::logger::write_log($crate::config::LogLevel::Error, $target, format_args!($($arg)+));
        }
    };
}

pub(crate) use {log_debug, log_error, log_info, log_warn};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_log_level_filtering_and_file_write() {
        let dir = std::env::temp_dir().join("oh_unzip_logger_tests");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let test_log = dir.join("test.log");

        // Test filtering logic via priority
        assert!(LogLevel::Error.priority() < LogLevel::Warn.priority());
        assert!(LogLevel::Warn.priority() < LogLevel::Info.priority());
        assert!(LogLevel::Info.priority() < LogLevel::Debug.priority());

        write_line_to_path(&test_log, LogLevel::Info, "test", format_args!("hello {}", 42));
        write_line_to_path(&test_log, LogLevel::Error, "test", format_args!("boom"));

        if let Ok(mut guard) = sink().lock() {
            guard.close();
        }

        let content = fs::read_to_string(&test_log).unwrap();
        assert!(content.contains("[INFO ] [test] hello 42"));
        assert!(content.contains("[ERROR] [test] boom"));

        let _ = fs::remove_dir_all(&dir);
    }
}
