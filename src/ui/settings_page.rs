use super::OhUnzipApp;
use crate::config::{AppConfig, LogLevel, OutputMode, ParserFallbackMode};
use crate::context_menu;
use crate::logger::{self, log_info};
use crate::seven_zip;
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Icon, IconName, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariant, ButtonVariants as _},
    h_flex,
    input::Input,
    popover::Popover,
    scroll::ScrollableElement as _,
    switch::Switch,
    tooltip::Tooltip,
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

impl OhUnzipApp {
    pub(super) fn browse_seven_zip(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("选择 7z.exe".into()),
        });

        cx.spawn_in(window, async move |this, cx| {
            if let Ok(Ok(Some(paths))) = receiver.await {
                if let Some(path) = paths.into_iter().next() {
                    let path_str = path.to_string_lossy().to_string();
                    let _ = this.update_in(cx, |app, window, cx| {
                        app.seven_zip_path_input.update(cx, |state, cx| {
                            state.set_value(path_str.clone(), window, cx);
                        });
                        app.apply_seven_zip_path(path_str, cx);
                    });
                }
            }
        })
        .detach();
    }

    pub(super) fn browse_custom_output_dir(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some("选择输出目录".into()),
        });

        cx.spawn_in(window, async move |this, cx| {
            if let Ok(Ok(Some(paths))) = receiver.await {
                if let Some(path) = paths.into_iter().next() {
                    let path_str = path.to_string_lossy().to_string();
                    let _ = this.update_in(cx, |app, window, cx| {
                        app.custom_out_dir_input.update(cx, |state, cx| {
                            state.set_value(path_str.clone(), window, cx);
                        });
                        app.config.custom_output_dir = path_str;
                        app.config.output_mode = OutputMode::CustomDir;
                        app.save_config();
                        app.set_toast("已更新输出目录", false, cx);
                    });
                }
            }
        })
        .detach();
    }

    pub(super) fn apply_seven_zip_path(&mut self, raw_path: String, cx: &mut Context<Self>) {
        let trimmed = raw_path.trim().to_string();
        self.config.seven_zip_path = trimmed.clone();
        self.seven_zip = seven_zip::detect_seven_zip(&trimmed);
        self.save_config();
        match &self.seven_zip {
            Some(info) => self.set_toast(format!("已连接 {}", info.version), false, cx),
            None => self.set_toast("无效的 7z 路径", true, cx),
        }
    }

    pub(super) fn apply_bomb_limit_input(
        &mut self,
        raw: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match parse_bomb_limit_gb(raw) {
            Some(mb) => {
                self.config.max_total_extract_mb = mb;
                self.save_config();
                let formatted = format_bomb_limit_gb(mb);
                self.max_bomb_gb_input
                    .update(cx, |s, cx| s.set_value(formatted.clone(), window, cx));
                if mb == 0 {
                    self.set_toast("防炸弹上限: 不限", false, cx);
                } else {
                    self.set_toast(format!("防炸弹上限: {formatted} GB"), false, cx);
                }
            }
            None => {
                let fallback = format_bomb_limit_gb(self.config.max_total_extract_mb);
                self.max_bomb_gb_input
                    .update(cx, |s, cx| s.set_value(fallback, window, cx));
                self.set_toast("请输入有效数字（GB，0 表示不限）", true, cx);
            }
        }
    }

    pub(super) fn render_settings(&self, cx: &Context<Self>) -> impl IntoElement + use<> {
        let theme = cx.theme();
        let is_custom = self.config.output_mode == OutputMode::CustomDir;

        v_flex()
            .size_full()
            .p_4()
            .gap_4()
            .overflow_y_scrollbar()
            // 7-Zip path
            .child(
                v_flex()
                    .gap_1p5()
                    .child(
                        h_flex()
                            .justify_between()
                            .items_center()
                            .child(div().text_xs().font_semibold().child("7-Zip 路径"))
                            .when_some(self.seven_zip.as_ref(), |el, info| {
                                el.child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(info.path.display().to_string()),
                                )
                            }),
                    )
                    .child(
                        h_flex()
                            .gap_1p5()
                            .items_center()
                            .child(
                                div()
                                    .flex_1()
                                    .child(Input::new(&self.seven_zip_path_input).small()),
                            )
                            .child(
                                Button::new("browse-7z")
                                    .small()
                                    .secondary()
                                    .icon(IconName::FolderOpen)
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.browse_seven_zip(window, cx);
                                    })),
                            )
                            .child(
                                Button::new("auto-7z")
                                    .small()
                                    .ghost()
                                    .label("自动")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.seven_zip_path_input
                                            .update(cx, |s, cx| s.set_value("", window, cx));
                                        this.apply_seven_zip_path(String::new(), cx);
                                    })),
                            ),
                    ),
            )
            // Output directory
            .child(
                v_flex()
                    .gap_1p5()
                    .child(div().text_xs().font_semibold().child("输出目录"))
                    .child(
                        h_flex()
                            .gap_1p5()
                            .child(
                                Button::new("out-same")
                                    .small()
                                    .with_variant(if !is_custom {
                                        ButtonVariant::Primary
                                    } else {
                                        ButtonVariant::Secondary
                                    })
                                    .label("原文件同级")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.config.output_mode = OutputMode::SameDir;
                                        this.save_config();
                                        cx.notify();
                                    })),
                            )
                            .child(
                                Button::new("out-custom")
                                    .small()
                                    .with_variant(if is_custom {
                                        ButtonVariant::Primary
                                    } else {
                                        ButtonVariant::Secondary
                                    })
                                    .label("指定目录")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.config.output_mode = OutputMode::CustomDir;
                                        this.save_config();
                                        cx.notify();
                                    })),
                            ),
                    )
                    .when(is_custom, |el| {
                        el.child(
                            h_flex()
                                .gap_1p5()
                                .items_center()
                                .child(
                                    div()
                                        .flex_1()
                                        .child(Input::new(&self.custom_out_dir_input).small()),
                                )
                                .child(
                                    Button::new("browse-out")
                                        .small()
                                        .secondary()
                                        .icon(IconName::FolderOpen)
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.browse_custom_output_dir(window, cx);
                                        })),
                                ),
                        )
                    }),
            )
            // Compact toggles
            .child(
                v_flex()
                    .gap_2p5()
                    .pt_2()
                    .border_t_1()
                    .border_color(theme.border)
                    .child(self.toggle_row(
                        "opt-context-menu",
                        "右键菜单",
                        self.context_menu_registered,
                        cx.listener(|this, enable: &bool, _, cx| {
                            let res = if *enable {
                                context_menu::register()
                            } else {
                                context_menu::unregister()
                            };
                            match res {
                                Ok(()) => {
                                    this.context_menu_registered = *enable;
                                    this.set_toast(
                                        if *enable {
                                            "已注册到右键菜单"
                                        } else {
                                            "已移除右键菜单"
                                        },
                                        false,
                                        cx,
                                    );
                                }
                                Err(err) => {
                                    this.context_menu_registered = context_menu::is_registered();
                                    this.set_toast(err, true, cx);
                                }
                            }
                        }),
                        cx,
                    ))
                    .child(self.toggle_row(
                        "opt-disguised",
                        "处理后缀",
                        self.config.detect_disguised,
                        cx.listener(|this, v: &bool, _, cx| {
                            this.config.detect_disguised = *v;
                            this.save_config();
                            cx.notify();
                        }),
                        cx,
                    ))
                    .child(self.toggle_row(
                        "opt-polyglot",
                        "隐写图种",
                        self.config.detect_polyglot,
                        cx.listener(|this, v: &bool, _, cx| {
                            this.config.detect_polyglot = *v;
                            this.save_config();
                            cx.notify();
                        }),
                        cx,
                    ))
                    .child(self.toggle_row(
                        "opt-skip-office",
                        "跳过组件",
                        self.config.skip_office_zip,
                        cx.listener(|this, v: &bool, _, cx| {
                            this.config.skip_office_zip = *v;
                            this.save_config();
                            cx.notify();
                        }),
                        cx,
                    ))
                    .child(self.toggle_row(
                        "opt-clean-mid",
                        "清理中间包",
                        self.config.clean_intermediate,
                        cx.listener(|this, v: &bool, _, cx| {
                            this.config.clean_intermediate = *v;
                            this.save_config();
                            cx.notify();
                        }),
                        cx,
                    ))
                    .child(self.toggle_row(
                        "opt-fname-hint",
                        "文件名密码",
                        self.config.extract_filename_password_hint,
                        cx.listener(|this, v: &bool, _, cx| {
                            this.config.extract_filename_password_hint = *v;
                            this.save_config();
                            cx.notify();
                        }),
                        cx,
                    ))
                    .child(self.toggle_row(
                        "opt-trash-src",
                        "解完移回收站",
                        self.config.move_source_to_trash,
                        cx.listener(|this, v: &bool, _, cx| {
                            this.config.move_source_to_trash = *v;
                            this.save_config();
                            cx.notify();
                        }),
                        cx,
                    ))
                    .child(self.toggle_row(
                        "opt-notify",
                        "完成系统通知",
                        self.config.notify_on_complete,
                        cx.listener(|this, v: &bool, _, cx| {
                            this.config.notify_on_complete = *v;
                            this.save_config();
                            cx.notify();
                        }),
                        cx,
                    ))
                    .child(self.toggle_row(
                        "opt-exit-on-complete",
                        "解压完成后退出",
                        self.config.exit_on_complete,
                        cx.listener(|this, v: &bool, _, cx| {
                            this.config.exit_on_complete = *v;
                            this.save_config();
                            log_info!("settings", "解压完成后退出 -> {}", *v);
                            cx.notify();
                        }),
                        cx,
                    ))
                    .child(self.render_program_log_row(cx))
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .child(div().text_sm().text_color(theme.foreground).child("嵌套层数"))
                            .child(
                                h_flex()
                                    .items_center()
                                    .gap_1p5()
                                    .child(
                                        Button::new("depth-dec")
                                            .xsmall()
                                            .secondary()
                                            .icon(IconName::Minus)
                                            .disabled(self.config.max_depth <= 1)
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                if this.config.max_depth > 1 {
                                                    this.config.max_depth -= 1;
                                                    this.save_config();
                                                    cx.notify();
                                                }
                                            })),
                                    )
                                    .child(
                                        div()
                                            .w(px(36.))
                                            .text_center()
                                            .text_xs()
                                            .child(format!("{}", self.config.max_depth)),
                                    )
                                    .child(
                                        Button::new("depth-inc")
                                            .xsmall()
                                            .secondary()
                                            .icon(IconName::Plus)
                                            .disabled(self.config.max_depth >= 20)
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                if this.config.max_depth < 20 {
                                                    this.config.max_depth += 1;
                                                    this.save_config();
                                                    cx.notify();
                                                }
                                            })),
                                    ),
                            ),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .child(div().text_sm().text_color(theme.foreground).child("防炸弹上限"))
                            .child(
                                h_flex()
                                    .items_center()
                                    .gap_1p5()
                                    .child(
                                        div()
                                            .w(px(68.))
                                            .child(Input::new(&self.max_bomb_gb_input).xsmall()),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(if self.config.max_total_extract_mb == 0 {
                                                "不限"
                                            } else {
                                                "GB"
                                            }),
                                    ),
                            ),
                    ),
            )
            // Experimental toggles
            .child(
                v_flex()
                    .gap_2p5()
                    .pt_2()
                    .border_t_1()
                    .border_color(theme.border)
                    .child(
                        div()
                            .text_xs()
                            .font_semibold()
                            .text_color(theme.muted_foreground)
                            .child("实验性"),
                    )
                    .child(self.render_parser_mode_row(cx))
                    .child(self.render_in_place_source_row(cx)),
            )
            .when(AppConfig::is_portable_mode(), |el| {
                el.child(
                    div()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(format!(
                            "便携模式 · {}",
                            AppConfig::config_file_path().display()
                        )),
                )
            })
    }

    fn render_parser_mode_row(&self, cx: &Context<Self>) -> Div {
        let theme = cx.theme();
        let active_mode = self.config.experimental_parser_mode;
        let app_weak = cx.entity().downgrade();

        let label_with_tooltip = h_flex()
            .id("opt-parser-mode-tip")
            .items_center()
            .gap_1()
            .cursor_pointer()
            .child(
                div()
                    .text_sm()
                    .text_color(theme.foreground)
                    .child("回退解析器模式"),
            )
            .child(
                Icon::new(IconName::Info)
                    .size(px(13.))
                    .text_color(theme.muted_foreground),
            )
            .tooltip(|window, cx| {
                Tooltip::element(|_, cx| {
                    let t = cx.theme();
                    v_flex()
                        .w(px(280.))
                        .gap_1()
                        .py_1()
                        .text_xs()
                        .child(
                            div()
                                .font_semibold()
                                .text_color(t.popover_foreground)
                                .child("快速识别失败后，回退 7-Zip 字节流解析器识别："),
                        )
                        .child(
                            div()
                                .text_color(t.muted_foreground)
                                .child("• 关闭：仅使用内置快速识别与常规 7z 探测"),
                        )
                        .child(
                            div()
                                .text_color(t.muted_foreground)
                                .child("• #:a 自动混合（默认）：未知后缀自动切入解析器，速度与兼容均衡"),
                        )
                        .child(
                            div()
                                .text_color(t.muted_foreground)
                                .child("• # 标准：按标准签名切分字节流，适合图种/视频种/自解压"),
                        )
                        .child(
                            div()
                                .text_color(t.muted_foreground)
                                .child("• #:e 穷举：逐字节检查归档起点，最彻底但大文件较慢"),
                        )
                })
                .build(window, cx)
            });

        let dropdown = Popover::new("parser-mode-pop")
            .anchor(Anchor::TopRight)
            .trigger(
                Button::new("parser-mode-trigger")
                    .xsmall()
                    .secondary()
                    .child(
                        h_flex()
                            .items_center()
                            .gap_1()
                            .child(div().text_xs().child(active_mode.label()))
                            .child(Icon::new(IconName::ChevronDown).size(px(12.))),
                    ),
            )
            .content(move |_, _, cx| {
                let t = cx.theme();
                let pop = cx.entity();

                v_flex().w(px(140.)).gap_0p5().children(
                    ParserFallbackMode::ALL.into_iter().map(|mode| {
                        let is_active = mode == active_mode;
                        let weak = app_weak.clone();
                        let pop_c = pop.clone();

                        h_flex()
                            .id(SharedString::from(format!("parser-mode-{mode:?}")))
                            .w_full()
                            .px_2()
                            .py_1p5()
                            .rounded(px(6.))
                            .cursor_pointer()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .bg(if is_active {
                                t.secondary.opacity(0.75)
                            } else {
                                transparent_black()
                            })
                            .hover(|s| s.bg(t.secondary.opacity(0.6)))
                            .on_click(move |_, window, cx| {
                                let _ = weak.update(cx, |app, cx| {
                                    app.config.experimental_parser_mode = mode;
                                    app.save_config();
                                    log_info!("settings", "回退解析器模式 -> {:?}", mode);
                                    if mode == ParserFallbackMode::Off {
                                        cx.notify();
                                    } else {
                                        app.set_toast(
                                            format!("回退解析器模式: {}", mode.label()),
                                            false,
                                            cx,
                                        );
                                    }
                                });
                                pop_c.update(cx, |st, cx| st.dismiss(window, cx));
                            })
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(t.foreground)
                                    .child(mode.label()),
                            )
                            .when(is_active, |el| {
                                el.child(
                                    Icon::new(IconName::Check)
                                        .size(px(13.))
                                        .text_color(t.primary),
                                )
                            })
                    }),
                )
            });

        h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .child(label_with_tooltip)
            .child(dropdown)
    }

    fn render_in_place_source_row(&self, cx: &Context<Self>) -> Div {
        let theme = cx.theme();
        let label_with_tooltip = h_flex()
            .id("opt-in-place-source-tip")
            .items_center()
            .gap_1()
            .cursor_pointer()
            .child(div().text_sm().text_color(theme.foreground).child("源文件操作"))
            .child(
                Icon::new(IconName::TriangleAlert)
                    .size(px(13.))
                    .text_color(theme.warning),
            )
            .tooltip(|window, cx| {
                Tooltip::element(|_, cx| {
                    let t = cx.theme();
                    v_flex()
                        .w(px(290.))
                        .gap_1()
                        .py_1()
                        .text_xs()
                        .child(
                            div()
                                .font_semibold()
                                .text_color(t.popover_foreground)
                                .child("直接原地改写源文件本体（免去大文件副本拷贝）："),
                        )
                        .child(
                            div()
                                .text_color(t.muted_foreground)
                                .child("• Apate 隐写：毫秒级原地覆写头部并截断尾部"),
                        )
                        .child(
                            div()
                                .text_color(t.muted_foreground)
                                .child("• 图种 / 拼接 / 解析器分段：原地剥离前导与尾部冗余，省去双倍空间"),
                        )
                        .child(
                            div()
                                .text_color(t.warning)
                                .child("• 注意：会永久将源文件改写为真实压缩包，请确认无需保留伪装外壳再开启"),
                        )
                })
                .build(window, cx)
            });

        h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .child(label_with_tooltip)
            .child(
                Switch::new("opt-exp-in-place-source")
                    .checked(self.config.experimental_in_place_source)
                    .on_change(cx.listener(|this, v: &bool, _, cx| {
                        this.config.experimental_in_place_source = *v;
                        this.save_config();
                        log_info!("settings", "源文件操作 -> {}", *v);
                        if *v {
                            this.set_toast("已开启：支持的隐写文件将直接原地改写源文件", false, cx);
                        } else {
                            cx.notify();
                        }
                    })),
            )
    }

    fn render_program_log_row(&self, cx: &Context<Self>) -> Div {
        let theme = cx.theme();
        let enabled = self.config.log_enabled;
        let active_level = self.config.log_level;
        let app_weak = cx.entity().downgrade();
        let log_path_display = logger::log_file_path().display().to_string();

        let label_with_tooltip = h_flex()
            .id("opt-program-log-tip")
            .items_center()
            .gap_1()
            .cursor_pointer()
            .child(div().text_sm().text_color(theme.foreground).child("程序日志"))
            .child(
                Icon::new(IconName::Info)
                    .size(px(13.))
                    .text_color(theme.muted_foreground),
            )
            .tooltip(move |window, cx| {
                let path_str = log_path_display.clone();
                Tooltip::element(move |_, cx| {
                    let t = cx.theme();
                    v_flex()
                        .w(px(290.))
                        .gap_1()
                        .py_1()
                        .text_xs()
                        .child(
                            div()
                                .font_semibold()
                                .text_color(t.popover_foreground)
                                .child("将关键运行节点写入本地日志文件以便排查问题："),
                        )
                        .child(
                            div()
                                .text_color(t.muted_foreground)
                                .child("• 级别：DEBUG（最详细）/ INFO / WARN / ERROR"),
                        )
                        .child(
                            div()
                                .text_color(t.muted_foreground)
                                .child("• 自动轮转：单文件上限 10 MB，不记录明文密码"),
                        )
                        .child(
                            div()
                                .text_color(t.muted_foreground)
                                .child(format!("• 路径：{path_str}")),
                        )
                })
                .build(window, cx)
            });

        let level_dropdown = Popover::new("log-level-pop")
            .anchor(Anchor::TopRight)
            .trigger(
                Button::new("log-level-trigger")
                    .xsmall()
                    .secondary()
                    .child(
                        h_flex()
                            .items_center()
                            .gap_1()
                            .child(div().text_xs().child(active_level.label()))
                            .child(Icon::new(IconName::ChevronDown).size(px(12.))),
                    ),
            )
            .content(move |_, _, cx| {
                let t = cx.theme();
                let pop = cx.entity();

                v_flex().w(px(108.)).gap_0p5().children(
                    LogLevel::ALL.into_iter().map(|level| {
                        let is_active = level == active_level;
                        let weak = app_weak.clone();
                        let pop_c = pop.clone();

                        h_flex()
                            .id(SharedString::from(format!("log-level-{level:?}")))
                            .w_full()
                            .px_2()
                            .py_1p5()
                            .rounded(px(6.))
                            .cursor_pointer()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .bg(if is_active {
                                t.secondary.opacity(0.75)
                            } else {
                                transparent_black()
                            })
                            .hover(|s| s.bg(t.secondary.opacity(0.6)))
                            .on_click(move |_, window, cx| {
                                let _ = weak.update(cx, |app, cx| {
                                    app.config.log_level = level;
                                    app.save_config();
                                    logger::configure(app.config.log_enabled, app.config.log_level);
                                    if app.config.log_enabled {
                                        app.set_toast(
                                            format!("程序日志级别: {}", level.label()),
                                            false,
                                            cx,
                                        );
                                    } else {
                                        cx.notify();
                                    }
                                });
                                pop_c.update(cx, |st, cx| st.dismiss(window, cx));
                            })
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(t.foreground)
                                    .child(level.label()),
                            )
                            .when(is_active, |el| {
                                el.child(
                                    Icon::new(IconName::Check)
                                        .size(px(13.))
                                        .text_color(t.primary),
                                )
                            })
                    }),
                )
            });

        h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .child(label_with_tooltip)
            .child(
                h_flex()
                    .items_center()
                    .gap_2()
                    .when(enabled, |el| {
                        el.child(
                            Button::new("open-log-dir")
                                .xsmall()
                                .ghost()
                                .icon(IconName::FolderOpen)
                                .on_click(cx.listener(|_, _, window, cx| {
                                    let log_path = logger::log_file_path();
                                    let dir = log_path
                                        .parent()
                                        .unwrap_or_else(|| std::path::Path::new("."));
                                    let _ = std::fs::create_dir_all(dir);
                                    Self::open_in_file_manager(dir, window, cx);
                                })),
                        )
                    })
                    .child(level_dropdown)
                    .child(
                        Switch::new("opt-program-log")
                            .checked(enabled)
                            .on_change(cx.listener(|this, v: &bool, _, cx| {
                                this.config.log_enabled = *v;
                                this.save_config();
                                logger::configure(this.config.log_enabled, this.config.log_level);
                                if *v {
                                    this.set_toast(
                                        format!(
                                            "已开启程序日志 ({})",
                                            this.config.log_level.label()
                                        ),
                                        false,
                                        cx,
                                    );
                                } else {
                                    this.set_toast("已关闭程序日志", false, cx);
                                }
                            })),
                    ),
            )
    }

    fn toggle_row(
        &self,
        id: &'static str,
        title: &'static str,
        checked: bool,
        on_change: impl Fn(&bool, &mut Window, &mut App) + 'static,
        cx: &Context<Self>,
    ) -> Div {
        let theme = cx.theme();
        h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .child(div().text_sm().text_color(theme.foreground).child(title))
            .child(Switch::new(id).checked(checked).on_change(on_change))
    }
}

pub(super) fn format_bomb_limit_gb(mb: u64) -> String {
    if mb == 0 {
        "0".to_string()
    } else if mb.is_multiple_of(1024) {
        format!("{}", mb / 1024)
    } else {
        format!("{:.1}", mb as f64 / 1024.0)
    }
}

pub(super) fn parse_bomb_limit_gb(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Some(0);
    }
    let gb: f64 = trimmed.parse().ok()?;
    if !gb.is_finite() || gb < 0.0 {
        return None;
    }
    if gb == 0.0 {
        return Some(0);
    }
    let clamped_gb = gb.min(1_048_576.0);
    Some(((clamped_gb * 1024.0).round() as u64).max(1))
}

#[cfg(test)]
mod tests {
    use super::{format_bomb_limit_gb, parse_bomb_limit_gb};

    #[test]
    fn test_bomb_limit_gb_formatting_and_parsing() {
        assert_eq!(format_bomb_limit_gb(0), "0");
        assert_eq!(format_bomb_limit_gb(20_480), "20");
        assert_eq!(format_bomb_limit_gb(512), "0.5");

        assert_eq!(parse_bomb_limit_gb(""), Some(0));
        assert_eq!(parse_bomb_limit_gb("0"), Some(0));
        assert_eq!(parse_bomb_limit_gb("20"), Some(20_480));
        assert_eq!(parse_bomb_limit_gb("0.5"), Some(512));
        assert_eq!(parse_bomb_limit_gb("100"), Some(102_400));
        assert_eq!(parse_bomb_limit_gb("-5"), None);
        assert_eq!(parse_bomb_limit_gb("abc"), None);
    }
}
