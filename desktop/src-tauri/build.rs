fn main() {
    let manifest = tauri_build::AppManifest::new().commands(&[
        "engine_health",
        "choose_project",
        "start_scan",
        "cancel_scan",
        "export_report",
        "open_reference",
    ]);
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(manifest))
        .expect("failed to build Tauri application");
}
