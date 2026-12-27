mod engine;

use engine::{validate_folder, Control, Session};
use serde::Serialize;
use serde_json::{json, Value};
use std::{collections::HashMap, path::PathBuf, sync::Mutex, time::Duration};
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_dialog::DialogExt;
use uuid::Uuid;

#[derive(Default)]
struct DesktopState {
    folders: Mutex<HashMap<String, PathBuf>>,
    active: Mutex<Option<Control>>,
    report: Mutex<Option<Value>>,
}

#[derive(Serialize)]
struct Project {
    id: String,
    path: String,
    discovery: Value,
}

fn valid_reference(value: &str) -> bool {
    value.len() <= 4096
        && url::Url::parse(value).is_ok_and(|url| {
            url.scheme() == "https"
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
        })
}

#[tauri::command]
fn open_reference(app: AppHandle, url: String) -> Result<(), String> {
    if !valid_reference(&url) {
        return Err("Invalid reference URL.".into());
    }
    let state = app.state::<DesktopState>();
    let report = state.report.lock().map_err(|_| "State unavailable.")?;
    let allowed = report
        .as_ref()
        .and_then(|r| r["findings"].as_array())
        .is_some_and(|findings| {
            findings.iter().any(|f| {
                f["advisory_url"].as_str() == Some(url.as_str())
                    || f["vulnerability_references"]
                        .as_array()
                        .is_some_and(|refs| refs.iter().any(|r| r.as_str() == Some(url.as_str())))
            })
        });
    if !allowed {
        return Err("Reference is not in the current report.".into());
    }
    drop(report);
    open_https_url(&url)
}

#[cfg(windows)]
fn open_https_url(url: &str) -> Result<(), String> {
    use std::{
        os::windows::ffi::OsStrExt,
        ptr::{null, null_mut},
    };
    use windows_sys::Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL};
    let wide: Vec<u16> = std::ffi::OsStr::new(url)
        .encode_wide()
        .chain(Some(0))
        .collect();
    let result = unsafe {
        ShellExecuteW(
            null_mut(),
            null(),
            wide.as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        )
    };
    if result as isize <= 32 {
        Err("Cannot open reference.".into())
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
fn open_https_url(_: &str) -> Result<(), String> {
    Err("Opening references is unavailable on this platform.".into())
}

#[cfg(test)]
mod reference_tests {
    use super::valid_reference;
    #[test]
    fn only_https_references_without_credentials_are_valid() {
        assert!(valid_reference("https://example.org/advisory"));
        for url in [
            "file:///tmp/a",
            "javascript:alert(1)",
            "http://example.org",
            "https://user@example.org",
        ] {
            assert!(!valid_reference(url));
        }
    }
}

fn query(operation: &str, fields: Value) -> Result<Value, String> {
    Session::start()?.request(operation, None, fields, Duration::from_secs(30), |_| {})
}

#[tauri::command]
async fn engine_health() -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(|| query("health", json!({})))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn choose_project(app: AppHandle) -> Result<Option<Project>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let Some(selected) = app.dialog().file().blocking_pick_folder() else {
            return Ok(None);
        };
        let path = validate_folder(
            &selected
                .into_path()
                .map_err(|_| "Invalid folder selection.")?,
        )?;
        let discovery = query("discover", json!({"folder": path}))?;
        let id = Uuid::new_v4().to_string();
        let state = app.state::<DesktopState>();
        let mut folders = state.folders.lock().map_err(|_| "State unavailable.")?;
        folders.clear();
        folders.insert(id.clone(), path.clone());
        Ok(Some(Project {
            id,
            path: display_path(&path),
            discovery,
        }))
    })
    .await
    .map_err(|e| e.to_string())?
}

fn display_path(path: &std::path::Path) -> String {
    let text = path.to_string_lossy();
    #[cfg(windows)]
    {
        if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
            return format!(r"\\{rest}");
        }
        if let Some(rest) = text.strip_prefix(r"\\?\") {
            return rest.to_owned();
        }
    }
    text.into_owned()
}

#[tauri::command]
async fn start_scan(
    app: AppHandle,
    project_id: String,
    scanners: Vec<String>,
) -> Result<String, String> {
    if scanners.is_empty()
        || scanners.len() > 2
        || scanners.iter().any(|s| s != "bandit" && s != "pip-audit")
        || (scanners.len() == 2 && scanners[0] == scanners[1])
    {
        return Err("Select supported scanners.".into());
    }
    let state = app.state::<DesktopState>();
    let path = state
        .folders
        .lock()
        .map_err(|_| "State unavailable.")?
        .get(&project_id)
        .cloned()
        .ok_or("Select a project first.")?;
    let mut active = state.active.lock().map_err(|_| "State unavailable.")?;
    if active.is_some() {
        return Err("A scan is already running.".into());
    }
    let session = Session::start()?;
    let scan_id = Uuid::new_v4().to_string();
    *active = Some(session.control(scan_id.clone()));
    drop(active);
    let id = scan_id.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let mut session = session;
        let result = session.request(
            "scan",
            Some(&id),
            json!({"folder": path, "scanners": scanners}),
            Duration::from_secs(3600),
            |event| {
                let _ = app.emit("scan-event", json!({"scan_id": id, "event": event}));
            },
        );
        let state = app.state::<DesktopState>();
        if let Ok(mut active) = state.active.lock() {
            *active = None;
        }
        match result {
            Ok(data) => {
                if let Some(report) = data.get("report") {
                    if let Ok(mut stored) = state.report.lock() {
                        *stored = Some(report.clone());
                    }
                }
                let _ = app.emit("scan-finished", json!({"scan_id": id, "data": data}));
            }
            Err(error) => {
                let _ = app.emit("scan-failed", json!({"scan_id": id, "error": error}));
            }
        }
    });
    Ok(scan_id)
}

#[tauri::command]
fn cancel_scan(state: State<'_, DesktopState>) -> Result<(), String> {
    let active = state.active.lock().map_err(|_| "State unavailable.")?;
    active.as_ref().ok_or("No scan is running.")?.cancel();
    Ok(())
}

#[tauri::command]
async fn export_report(app: AppHandle, format: String) -> Result<bool, String> {
    if !["json", "html", "sarif", "cyclonedx", "spdx"].contains(&format.as_str()) {
        return Err("Unsupported format.".into());
    }
    let report = app
        .state::<DesktopState>()
        .report
        .lock()
        .map_err(|_| "State unavailable.")?
        .clone()
        .ok_or("Run a scan first.")?;
    tauri::async_runtime::spawn_blocking(move || {
        let extension = match format.as_str() {
            "html" => "html",
            "sarif" => "sarif",
            _ => "json",
        };
        let Some(destination) = app
            .dialog()
            .file()
            .set_file_name(format!("cybernest-{format}.{extension}"))
            .blocking_save_file()
        else {
            return Ok(false);
        };
        let path = destination
            .into_path()
            .map_err(|_| "Invalid save location.")?;
        let text = query("render", json!({"format": format, "report": report}))?;
        let content = text["text"].as_str().ok_or("Invalid report response.")?;
        std::fs::write(path, content).map_err(|e| format!("Cannot save report: {e}"))?;
        Ok(true)
    })
    .await
    .map_err(|e| e.to_string())?
}

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(DesktopState::default())
        .invoke_handler(tauri::generate_handler![
            engine_health,
            choose_project,
            start_scan,
            cancel_scan,
            export_report,
            open_reference
        ])
        .on_window_event(|window, event| {
            if matches!(event, tauri::WindowEvent::CloseRequested { .. }) {
                if let Ok(active) = window.state::<DesktopState>().active.lock() {
                    if let Some(control) = active.as_ref() {
                        control.stop();
                    }
                }
            }
        })
        .run(tauri::generate_context!())
        .expect("failed to run CyberNest");
}
