#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod config;
mod context_menu;
mod detector;
mod extractor;
mod logger;
mod lz4;
mod notify;
mod seven_zip;
mod single_instance;
mod stego;
mod theme;
mod trash;
mod ui;

use gpui_kit::*;
use single_instance::InstanceRole;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use ui::{OhUnzipApp, StartupAction};

fn parse_startup_action() -> Option<StartupAction> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return None;
    }

    match args[0].as_str() {
        "--extract-here" => {
            let paths: Vec<PathBuf> = args[1..].iter().map(PathBuf::from).collect();
            if paths.is_empty() {
                None
            } else {
                Some(StartupAction::ExtractHere(paths))
            }
        }
        "--extract-to" => {
            let paths: Vec<PathBuf> = args[1..].iter().map(PathBuf::from).collect();
            if paths.is_empty() {
                None
            } else {
                Some(StartupAction::ExtractTo(paths))
            }
        }
        _ => {
            let paths: Vec<PathBuf> = args
                .iter()
                .filter(|a| !a.starts_with('-'))
                .map(PathBuf::from)
                .collect();
            if paths.is_empty() {
                None
            } else {
                Some(StartupAction::ExtractDefault(paths))
            }
        }
    }
}

fn main() {
    let initial_cfg = config::AppConfig::load();
    logger::configure(initial_cfg.log_enabled, initial_cfg.log_level);

    let startup_action = parse_startup_action();
    logger::log_info!(
        "main",
        "OhUnzip v{} 启动 (pid={}, parser_mode={:?}, in_place_source={}, exit_on_complete={}, has_startup_action={})",
        env!("CARGO_PKG_VERSION"),
        std::process::id(),
        initial_cfg.experimental_parser_mode,
        initial_cfg.experimental_in_place_source,
        initial_cfg.exit_on_complete,
        startup_action.is_some()
    );

    let ipc_rx = match single_instance::init_single_instance(startup_action.as_ref()) {
        InstanceRole::Primary(rx) => {
            logger::log_debug!("main", "单实例选举为主实例");
            Arc::new(Mutex::new(Some(rx)))
        }
        InstanceRole::SecondaryForwarded => {
            logger::log_info!("main", "已将启动参数转发至运行中的主实例，当前进程退出");
            return;
        }
    };

    application()
        .with_assets(assets::AllAssets)
        .run(move |cx| {
            init(cx);

            theme::apply_theme(&initial_cfg.theme, cx);

            let init_height = if initial_cfg.logs_expanded {
                px(580.)
            } else {
                px(292.)
            };
            let bounds = Bounds::centered(None, size(px(500.), init_height), cx);
            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(400.), px(280.))),
                titlebar: Some(TitlebarOptions {
                    title: Some(concat!("OhUnzip v", env!("CARGO_PKG_VERSION")).into()),
                    ..Default::default()
                }),
                ..Default::default()
            };

            let action = startup_action.clone();
            let rx_holder = ipc_rx.clone();
            open_window(options, cx, |window, cx| {
                let rx = rx_holder.lock().ok().and_then(|mut g| g.take());
                cx.new(|cx| OhUnzipApp::new(action, rx, window, cx))
            })
            .expect("Failed to open OhUnzip window");
        });
}
