//! Tauri shell of the Android spike. The UI only sends commands. Folder
//! access and background work live in Kotlin (`GravitonPlugin`,
//! `BackupWorker`), which calls the same Rust code through UniFFI.

graviton_probe::uniffi_reexport_scaffolding!();

use graviton_probe::Step;
use tauri::Manager;

#[tauri::command]
async fn run_checks(app: tauri::AppHandle) -> Result<Vec<(String, bool, String, u64)>, String> {
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    let steps = tauri::async_runtime::spawn_blocking(move || {
        graviton_probe::run_all(dir.to_string_lossy().into())
    })
    .await
    .map_err(|e| e.to_string())?;
    Ok(steps.into_iter().map(|Step { name, ok, detail, millis }| (name, ok, detail, millis)).collect())
}

/// Registers the Kotlin side as an in-app Tauri plugin named `graviton`.
fn android_bridge<R: tauri::Runtime>() -> tauri::plugin::TauriPlugin<R> {
    tauri::plugin::Builder::new("graviton")
        .setup(|_app, _api| {
            #[cfg(target_os = "android")]
            _api.register_android_plugin("space.aureka.graviton.spike", "GravitonPlugin")?;
            Ok(())
        })
        .build()
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(android_bridge())
        .invoke_handler(tauri::generate_handler![run_checks])
        .run(tauri::generate_context!())
        .expect("error while running the spike app");
}
