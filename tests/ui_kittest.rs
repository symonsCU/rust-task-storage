use egui_kittest::kittest::Queryable;
use egui_kittest::Harness;
use rust_task_storage::model::{AppState, CulpritFilter, SortColumn, ViewMode};
use rust_task_storage::storage::model::StorageTree;
use rust_task_storage::ui::cards;
use rust_task_storage::ui::storage::StorageTabController;

fn sample_tree() -> StorageTree {
    let mut tree = StorageTree {
        root_path: r"C:\Sample".into(),
        ..Default::default()
    };
    let root = tree.push_node(None, r"C:\Sample", true, 0, 1000);
    tree.push_node(Some(root), "archive.zip", false, 8_000_000, 2000);
    let logs = tree.push_node(Some(root), "Logs", true, 0, 1500);
    tree.push_node(Some(logs), "app.log", false, 2_000_000, 2500);
    tree.finalize();
    tree
}

#[test]
fn storage_tab_renders_tree_file_and_programs_views() {
    let mut ctrl = StorageTabController::new();
    ctrl.state.tree = Some(sample_tree().into());
    ctrl.state.expanded.insert(0);
    ctrl.state.selected_node = Some(0);

    let mut harness = Harness::builder()
        .with_size(eframe::egui::vec2(1180.0, 760.0))
        .build_ui(move |ui| {
            ctrl.render(ui);
        });

    harness.run();
    assert!(harness.query_by_label("Tree View").is_some());
    assert!(harness.query_by_label("File View").is_some());
    assert!(harness.query_by_label("Installed Programs").is_some());
    assert!(harness.query_by_label("archive.zip").is_some());
    assert!(harness.query_by_label("Logs").is_some());

    // Switch to File View
    harness.get_by_label("File View").click();
    harness.run();
    assert!(harness.query_by_label("File Name").is_some());
    assert!(harness.query_by_label("archive.zip").is_some());

    // Switch to Installed Programs (spinner may be active while registry loads)
    harness.get_by_label("Installed Programs").click();
    harness.run_steps(2);
    assert!(harness.query_by_label("Program").is_some());
    assert!(harness.query_by_label("Publisher").is_some());
}

#[test]
fn theme_and_icons_render_with_accessible_labels() {
    use rust_task_storage::ui::{icons, theme};

    let mut harness = Harness::builder()
        .with_size(eframe::egui::vec2(640.0, 200.0))
        .build_ui(|ui| {
            theme::apply_theme(ui.ctx());
            ui.horizontal(|ui| {
                icons::draw_icon(ui, icons::UiIcon::Folder, theme::FOLDER_TINT, 14.0);
                icons::draw_icon(ui, icons::UiIcon::Lock, theme::STATUS_WARN, 14.0);
                let btn = ui.button("Check Locks");
                assert!(btn.rect.width() > 0.0);
            });
        });

    harness.run();
    assert!(harness.query_by_label("Check Locks").is_some());
}

#[test]
fn storage_breadcrumbs_mft_button_and_lock_jump_work() {
    use rust_task_storage::storage::model::{FileLockOwner, ScanSource};
    use rust_task_storage::ui::storage::StorageUiAction;
    use std::cell::Cell;
    use std::rc::Rc;

    let mut tree = sample_tree();
    tree.scan_source = ScanSource::NtfsMft;

    let mut ctrl = StorageTabController::new();
    ctrl.state.tree = Some(tree.into());
    ctrl.state.expanded.insert(0);
    ctrl.state.selected_node = Some(1);
    ctrl.show_lock_results_for_test(
        r"C:\Sample\archive.zip",
        vec![FileLockOwner {
            pid: 4242,
            app_name: "sqlite3.exe".into(),
            service_short_name: String::new(),
            process_type: "Console App".into(),
            restartable: false,
            locked_path: r"C:\Sample\archive.zip".into(),
        }],
    );

    let last_action = Rc::new(Cell::new(StorageUiAction::None));
    let action_sink = Rc::clone(&last_action);
    let mut elevated = false;

    {
        let mut harness = Harness::builder()
            .with_size(eframe::egui::vec2(1180.0, 760.0))
            .build_ui(move |ui| {
                let act = ctrl.render_tab(ui, elevated);
                if act != StorageUiAction::None {
                    action_sink.set(act);
                }
            });

        harness.run();
        assert!(harness.query_by_label("Scan with MFT (Admin)").is_some());
        assert!(harness.query_by_label("File Lock Inspector").is_some());
        assert!(harness.query_by_label("Jump to Performance").is_some());

        harness.get_by_label("Jump to Performance").click();
        harness.run();
        assert_eq!(last_action.get(), StorageUiAction::JumpToProcessPid(4242));
    }

    elevated = true;
    let mut ctrl2 = StorageTabController::new();
    ctrl2.state.tree = Some(sample_tree().into());
    let mut harness2 = Harness::builder()
        .with_size(eframe::egui::vec2(1180.0, 760.0))
        .build_ui(move |ui| {
            let _ = ctrl2.render_tab(ui, elevated);
        });
    harness2.run();
    assert!(harness2.query_by_label("Scan with MFT (Admin)").is_none());
}

#[test]
fn storage_duplicates_subtab_renders_controls_and_groups() {
    use rust_task_storage::storage::model::{DupFile, DuplicateGroup};
    use std::path::PathBuf;

    let mut ctrl = StorageTabController::new();
    ctrl.state.tree = Some(sample_tree().into());
    ctrl.show_dup_results_for_test(vec![DuplicateGroup {
        hash_hex: "deadbeef01234567".into(),
        file_size: 4_000_000,
        files: vec![
            DupFile {
                node_id: 1,
                path: PathBuf::from(r"C:\Sample\archive.zip"),
                modified_unix_secs: 2000,
            },
            DupFile {
                node_id: 3,
                path: PathBuf::from(r"C:\Sample\Logs\archive_copy.zip"),
                modified_unix_secs: 1000,
            },
        ],
    }]);

    let mut harness = Harness::builder()
        .with_size(eframe::egui::vec2(1180.0, 760.0))
        .build_ui(move |ui| {
            ctrl.render(ui);
        });

    harness.run();
    assert!(harness.query_by_label("Duplicates").is_some());
    harness.get_by_label("Duplicates").click();
    harness.run();

    assert!(harness.query_by_label("Find Duplicates").is_some());
    assert!(harness.query_by_label("Include System Folders").is_some());
    assert!(harness
        .query_by_label("Recycle Extras (Keep Newest)")
        .is_some());

    harness.get_by_label("Recycle Extras (Keep Newest)").click();
    harness.run();
    assert!(harness.query_by_label("Confirm").is_some());
}

#[test]
fn vital_card_click_sorts_then_second_click_restores_default_view() {
    let view = |s: &AppState| (s.view_mode, s.filter, s.sort_col, s.sort_desc);
    let default_view = view(&AppState::default());

    let mut state = AppState::default();
    state.vitals.hung_window_count = 1;
    let mut harness = Harness::builder()
        .with_size(eframe::egui::vec2(1180.0, 200.0))
        .build_ui_state(
            |ui, state: &mut AppState| {
                if let Some(vital) = cards::render_vital_cards(ui, state) {
                    cards::apply_vital_click(state, vital);
                }
            },
            state,
        );
    harness.run();
    assert_eq!(view(harness.state()), default_view);

    for (card, filter, sort) in [
        ("CPU", CulpritFilter::All, SortColumn::Cpu),
        ("MEMORY", CulpritFilter::All, SortColumn::Ram),
        ("DISK", CulpritFilter::All, SortColumn::Disk),
        ("GPU", CulpritFilter::All, SortColumn::Gpu),
        ("UI & NET", CulpritFilter::Hung, SortColumn::Score),
    ] {
        harness.get_by_label(card).click();
        harness.run();
        assert_eq!(
            view(harness.state()),
            (ViewMode::AllProcesses, filter, sort, true),
            "first click on {card}"
        );

        harness.get_by_label(card).click();
        harness.run();
        assert_eq!(
            view(harness.state()),
            default_view,
            "second click on {card}"
        );
    }
}
