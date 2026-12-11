//! Desktop notifications (org.freedesktop.Notifications) for `owly tray`,
//! with actions that open what arrived.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use futures_util::StreamExt;
use zbus::zvariant::Value;

#[zbus::proxy(
    interface = "org.freedesktop.Notifications",
    default_service = "org.freedesktop.Notifications",
    default_path = "/org/freedesktop/Notifications"
)]
trait Notifications {
    #[allow(clippy::too_many_arguments)]
    fn notify(
        &self,
        app_name: &str,
        replaces_id: u32,
        app_icon: &str,
        summary: &str,
        body: &str,
        actions: &[&str],
        hints: HashMap<&str, Value<'_>>,
        expire_timeout: i32,
    ) -> zbus::Result<u32>;

    #[zbus(signal)]
    fn action_invoked(&self, id: u32, action_key: String) -> zbus::Result<()>;
}

/// What a notification's actions act on.
#[derive(Debug, Clone)]
pub enum Target {
    /// A received file or folder: open it, or show it in the file manager.
    Path(PathBuf),
    /// A shared link: open it.
    Url(String),
}

#[derive(Clone)]
pub struct Notifier {
    conn: zbus::Connection,
    proxy: NotificationsProxy<'static>,
    targets: Arc<Mutex<HashMap<u32, Target>>>,
}

impl Notifier {
    /// On `conn`, the session bus. Starts a task that acts on clicks.
    pub async fn new(conn: zbus::Connection) -> zbus::Result<Self> {
        let proxy = NotificationsProxy::new(&conn).await?;
        let notifier = Notifier {
            conn,
            proxy,
            targets: Arc::default(),
        };
        let mut invoked = notifier.proxy.receive_action_invoked().await?;
        let me = notifier.clone();
        tokio::spawn(async move {
            while let Some(signal) = invoked.next().await {
                let Ok(args) = signal.args() else { continue };
                let target = me.targets.lock().unwrap().remove(&args.id);
                if let Some(target) = target {
                    me.act(&target, &args.action_key).await;
                }
            }
        });
        Ok(notifier)
    }

    /// Shows a notification. `critical` keeps it on screen.
    pub async fn send(&self, summary: &str, body: &str, target: Option<Target>, critical: bool) {
        let actions: &[&str] = match &target {
            Some(Target::Path(_)) => &["default", "Open", "folder", "Show in folder"],
            Some(Target::Url(_)) => &["default", "Open link"],
            None => &[],
        };
        let mut hints = HashMap::new();
        hints.insert("desktop-entry", Value::from("io.github.t4t5.Owly.Tray"));
        hints.insert("urgency", Value::from(if critical { 2u8 } else { 1u8 }));
        let id = self
            .proxy
            .notify(
                "Owly",
                0,
                "document-share",
                summary,
                &escape(body),
                actions,
                hints,
                -1,
            )
            .await;
        match id {
            Ok(id) => {
                if let Some(t) = target {
                    self.targets.lock().unwrap().insert(id, t);
                }
            }
            Err(e) => tracing::warn!("notification failed: {e}"),
        }
    }

    async fn act(&self, target: &Target, action: &str) {
        match (target, action) {
            (Target::Path(path), "folder") => {
                if self.show_in_folder(path).await.is_err() {
                    open(path.parent().unwrap_or(path).as_os_str());
                }
            }
            (Target::Path(path), _) => open(path.as_os_str()),
            (Target::Url(url), _) => open(url.as_ref()),
        }
    }

    async fn show_in_folder(&self, path: &Path) -> zbus::Result<()> {
        self.conn
            .call_method(
                Some("org.freedesktop.FileManager1"),
                "/org/freedesktop/FileManager1",
                Some("org.freedesktop.FileManager1"),
                "ShowItems",
                &(vec![file_uri(path)], ""),
            )
            .await
            .map(drop)
    }
}

/// Opens a path or URL with the desktop's handler.
pub fn open(what: &std::ffi::OsStr) {
    let _ = Command::new("xdg-open")
        .arg(what)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

/// The body allows a little markup; the sender's text mustn't use it (SEC-4).
fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// A `file://` URI, percent-encoding everything but unreserved characters
/// and `/`.
fn file_uri(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    let mut uri = String::from("file://");
    for &b in path.as_os_str().as_bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
            uri.push(b as char);
        } else {
            uri.push_str(&format!("%{b:02X}"));
        }
    }
    uri
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uris_and_markup_are_escaped() {
        assert_eq!(
            file_uri(Path::new("/home/a/Downloads/My photo #1.jpg")),
            "file:///home/a/Downloads/My%20photo%20%231.jpg"
        );
        assert_eq!(escape("<b>x</b> & y"), "&lt;b&gt;x&lt;/b&gt; &amp; y");
    }
}
