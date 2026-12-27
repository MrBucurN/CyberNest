use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    sync::{mpsc, Arc, Mutex},
    time::{Duration, Instant},
};
use uuid::Uuid;

const MAX_LINE: u64 = 32 * 1024 * 1024;
pub const PROTOCOL: u64 = 1;

#[derive(Serialize, Deserialize, Debug)]
pub struct Message {
    pub protocol_version: u64,
    pub request_id: Option<String>,
    pub operation: String,
    pub scan_id: Option<String>,
    #[serde(flatten)]
    pub body: Value,
}

pub fn parse_message(line: &str) -> Result<Message, String> {
    let msg: Message = serde_json::from_str(line).map_err(|_| "Invalid engine response.")?;
    if msg.protocol_version != PROTOCOL {
        return Err("Incompatible engine protocol.".into());
    }
    Ok(msg)
}

fn engine_command() -> Result<Command, String> {
    #[cfg(debug_assertions)]
    if let Some(python) = std::env::var_os("CYBERNEST_DEV_PYTHON") {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .map_err(|e| e.to_string())?;
        let mut cmd = Command::new(python);
        cmd.args(["-I", "-B"])
            .arg(root.join("cybernest/desktop_entry.py"))
            .current_dir(root);
        return Ok(cmd);
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let dir = exe.parent().ok_or("Cannot locate application directory.")?;
    let engine = dir.join(if cfg!(windows) {
        "cybernest-engine.exe"
    } else {
        "cybernest-engine"
    });
    if !engine.is_file() {
        return Err("The packaged Python engine is missing.".into());
    }
    let mut cmd = Command::new(engine);
    cmd.current_dir(dir);
    Ok(cmd)
}

#[cfg(windows)]
struct Job(windows_sys::Win32::Foundation::HANDLE);
#[cfg(windows)]
unsafe impl Send for Job {}
#[cfg(windows)]
unsafe impl Sync for Job {}
#[cfg(windows)]
impl Job {
    fn attach(child: &Child) -> Result<Self, String> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::JobObjects::*;
        unsafe {
            let handle = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if handle.is_null() {
                return Err("Cannot create engine job.".into());
            }
            let job = Self(handle);
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                &info as *const _ as _,
                std::mem::size_of_val(&info) as u32,
            ) == 0
                || AssignProcessToJobObject(handle, child.as_raw_handle() as _) == 0
            {
                return Err("Cannot isolate engine process tree.".into());
            }
            Ok(job)
        }
    }
    fn terminate(&self) {
        unsafe {
            windows_sys::Win32::System::JobObjects::TerminateJobObject(self.0, 1);
        }
    }
}
#[cfg(windows)]
impl Drop for Job {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}
#[cfg(not(windows))]
struct Job;
#[cfg(not(windows))]
impl Job {
    fn attach(_: &Child) -> Result<Self, String> {
        Ok(Self)
    }
    fn terminate(&self) {}
}

pub struct Session {
    child: Child,
    input: Arc<Mutex<ChildStdin>>,
    job: Arc<Job>,
    messages: mpsc::Receiver<Result<String, String>>,
}

#[derive(Clone)]
pub struct Control {
    input: Arc<Mutex<ChildStdin>>,
    job: Arc<Job>,
    pub scan_id: String,
}

impl Control {
    pub fn cancel(&self) {
        if let Ok(mut input) = self.input.lock() {
            let _ = writeln!(
                input,
                "{}",
                json!({"protocol_version": PROTOCOL, "request_id": Uuid::new_v4().to_string(), "operation":"cancel", "scan_id":self.scan_id})
            );
            let _ = input.flush();
        }
        let job = self.job.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(5));
            job.terminate();
        });
    }
    pub fn stop(&self) {
        self.job.terminate();
    }
}

impl Session {
    pub fn start() -> Result<Self, String> {
        let mut command = engine_command()?;
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        // Python and pip must not inherit project-controlled import or index settings.
        for (key, _) in std::env::vars_os() {
            let upper = key.to_string_lossy().to_uppercase();
            if upper.starts_with("PYTHON")
                || upper.starts_with("PIP_")
                || upper.starts_with("PIPAPI_")
            {
                command.env_remove(key);
            }
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("Cannot start engine: {e}"))?;
        let job = match Job::attach(&child) {
            Ok(job) => Arc::new(job),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        };
        let input = Arc::new(Mutex::new(
            child.stdin.take().ok_or("Missing engine input.")?,
        ));
        let output = child.stdout.take().ok_or("Missing engine output.")?;
        let (tx, messages) = mpsc::sync_channel(32);
        std::thread::spawn(move || {
            let mut reader = BufReader::new(output);
            loop {
                let mut bytes = Vec::new();
                let n = (&mut reader)
                    .take(MAX_LINE + 1)
                    .read_until(b'\n', &mut bytes);
                match n {
                    Ok(0) => break,
                    Ok(_) if bytes.len() as u64 <= MAX_LINE && bytes.last() == Some(&b'\n') => {
                        let line = String::from_utf8(bytes)
                            .map_err(|_| "Invalid engine encoding.".to_string());
                        if tx.send(line).is_err() {
                            break;
                        }
                    }
                    _ => {
                        let _ = tx.send(Err(
                            "Engine response exceeded the limit or could not be read.".into(),
                        ));
                        break;
                    }
                }
            }
        });
        Ok(Self {
            child,
            input,
            job,
            messages,
        })
    }

    pub fn control(&self, scan_id: String) -> Control {
        Control {
            input: self.input.clone(),
            job: self.job.clone(),
            scan_id,
        }
    }

    pub fn request(
        &mut self,
        operation: &str,
        scan_id: Option<&str>,
        fields: Value,
        timeout: Duration,
        mut event: impl FnMut(&Value),
    ) -> Result<Value, String> {
        let id = Uuid::new_v4().to_string();
        let mut request = fields
            .as_object()
            .cloned()
            .ok_or("Invalid request fields.")?;
        request.insert("protocol_version".into(), json!(PROTOCOL));
        request.insert("request_id".into(), json!(id));
        request.insert("operation".into(), json!(operation));
        request.insert("scan_id".into(), json!(scan_id));
        let line = Value::Object(request).to_string();
        if line.len() + 1 > 16 * 1024 * 1024 {
            return Err("Engine request exceeds the message limit.".into());
        }
        let mut input = self.input.lock().map_err(|_| "Engine input unavailable.")?;
        writeln!(input, "{line}").map_err(|_| "Cannot send engine request.")?;
        input.flush().map_err(|_| "Cannot send engine request.")?;
        drop(input);
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let line = self
                .messages
                .recv_timeout(left)
                .map_err(|_| "Engine timed out or stopped.")??;
            let msg = parse_message(&line)?;
            if msg.request_id.as_deref() != Some(&id) || msg.operation != operation {
                continue;
            }
            if msg.scan_id.as_deref() != scan_id {
                return Err("Engine scan identifier mismatch.".into());
            }
            match msg.body["type"].as_str() {
                Some("event") => event(&msg.body),
                Some("response") => return Ok(msg.body["data"].clone()),
                Some("error") => {
                    return Err(msg.body["error"]["message"]
                        .as_str()
                        .unwrap_or("Engine operation failed.")
                        .into())
                }
                _ => return Err("Unexpected engine response.".into()),
            }
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.job.terminate();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn validate_folder(path: &Path) -> Result<PathBuf, String> {
    let resolved = path.canonicalize().map_err(|_| "Folder does not exist.")?;
    if !resolved.is_dir() {
        return Err("Select a directory.".into());
    }
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_bad_protocol() {
        assert!(parse_message("not json").is_err());
        assert!(parse_message(r#"{"protocol_version":2,"operation":"health"}"#).is_err());
        assert!(parse_message(r#"{"protocol_version":1,"operation":"health"}"#).is_ok());
    }
    #[test]
    fn rejects_missing_folder() {
        let temp = tempfile::tempdir().unwrap();
        assert!(validate_folder(&temp.path().join("missing")).is_err());
        assert!(validate_folder(temp.path()).is_ok());
    }

    #[test]
    #[ignore = "requires CYBERNEST_DEV_PYTHON pointing to an installed engine environment"]
    fn python_sidecar_delivers_real_scan_and_shuts_down() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(
            temp.path().join("app.py"),
            "import subprocess\nsubprocess.run('demo', shell=True)\n",
        )
        .unwrap();
        let mut session = Session::start().unwrap();
        let health = session
            .request("health", None, json!({}), Duration::from_secs(30), |_| {})
            .unwrap();
        assert_eq!(health["protocol_versions"][0], PROTOCOL);
        let mut events = 0;
        let result = session
            .request(
                "scan",
                Some("integration"),
                json!({"folder": temp.path(), "scanners": ["bandit"]}),
                Duration::from_secs(60),
                |_| events += 1,
            )
            .unwrap();
        assert_eq!(result["status"], "completed");
        assert!(events >= 3);
        assert!(!result["report"]["findings"].as_array().unwrap().is_empty());
        assert_eq!(
            result["report"]["scan_scope"]["coverage_status"],
            "complete"
        );
        let shutdown = session
            .request("shutdown", None, json!({}), Duration::from_secs(30), |_| {})
            .unwrap();
        assert_eq!(shutdown["shutdown"], true);
    }

    #[test]
    #[ignore = "requires CYBERNEST_DEV_PYTHON pointing to an installed engine environment"]
    fn python_sidecar_request_timeout_closes_process() {
        let mut session = Session::start().unwrap();
        let result = session.request("health", None, json!({}), Duration::from_millis(1), |_| {});
        assert!(result.is_err());
    }

    #[test]
    #[ignore = "requires CYBERNEST_DEV_PYTHON pointing to an installed engine environment"]
    fn python_sidecar_cancels_an_active_scan() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("app.py"), "pass\n").unwrap();
        let mut session = Session::start().unwrap();
        let control = session.control("cancel-test".into());
        let result = session
            .request(
                "scan",
                Some("cancel-test"),
                json!({"folder": temp.path(), "scanners": ["bandit"]}),
                Duration::from_secs(30),
                |event| {
                    if event["event"] == "scan_started" {
                        control.cancel();
                    }
                },
            )
            .unwrap();
        assert_eq!(result["status"], "cancelled");
    }
}
