//! `owly tray`: a status icon that turns AirDrop receiving on and off, for
//! the owner's own Apple devices only.
//!
//! Switched on, it takes owlyd's radio as `owly radio up` does and runs the
//! receiver as `owly receive` does, but in Contacts Only (ID-3): a sender
//! whose validation record doesn't verify to Apple's root and name one of
//! the identifiers in `~/.config/owly/receiver.toml` never sees this
//! computer, and its `/Ask` is declined unasked. Those that do are the
//! owner's, and their transfers are accepted without a prompt (ASK-6) into
//! the Downloads folder, with a notification. Switched off, or on quit, it
//! gives the radio back and brings Wi-Fi back up.
//!
//! `~/.config/owly/receiver.toml`:
//!
//! ```toml
//! me = ["+1 555 555 0100", "you@example.com"]   # with the country code
//! # name = "My PC"              # what the phone shows; else the host name
//! # dir = "/home/you/Downloads" # else the XDG download directory
//! ```

use std::collections::HashMap;
use std::net::SocketAddrV6;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::StreamExt;
use ksni::menu::{CheckmarkItem, StandardItem};
use ksni::{Icon, MenuItem, ToolTip, TrayMethods};
use owly_airdrop::driver::mdns::Mdns;
use owly_airdrop::driver::receiver::{Options, Receiver, ReceiverEvent};
use owly_airdrop::driver::tls::Identity;
use owly_airdrop::proto::mdns::Service;
use owly_airdrop::proto::receiver::{Config, Visibility};
use owly_airdrop::proto::record::{Anchors, Owner, Record};
use owlyd::api::{self, LinkInfo, RadioProxy};
use serde::Deserialize;
use tokio::sync::{mpsc, oneshot};

use crate::airdrop::{Interface, RECEIVE_PORT, burst, interface_service_id};
use crate::notify::{Notifier, Target};
use crate::wifi;

/// The session bus name that keeps it to one tray per session.
const BUS_NAME: &str = "io.github.t4t5.Owly.Tray";
/// The flags `owly receive` announces (MDNS-4).
const FLAGS: u32 = 0x089;
/// How long to wait for awdl0's link-local address after the lease.
const ADDRESS_WAIT: Duration = Duration::from_secs(10);

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    /// The owner's phone numbers and email addresses (§7).
    #[serde(default)]
    me: Vec<String>,
    name: Option<String>,
    dir: Option<PathBuf>,
}

fn config_dir() -> Option<PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| home().map(|h| h.join(".config")))
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

fn settings_path() -> Option<PathBuf> {
    Some(config_dir()?.join("owly/receiver.toml"))
}

/// The settings, or what's wrong with them, for the person.
fn load_settings() -> Result<Settings, String> {
    let path = settings_path().ok_or("no HOME")?;
    let text = std::fs::read_to_string(&path).map_err(|e| {
        format!(
            "Can't read {} ({e}). Put your phone number and email in it: me = [\"+1 555 555 0100\", \"you@example.com\"]",
            path.display()
        )
    })?;
    let settings: Settings =
        toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    if Owner::new(&settings.me).is_empty() {
        return Err(format!(
            "{} lists no phone number or email under `me`, so no phone could see this computer.",
            path.display()
        ));
    }
    Ok(settings)
}

/// XDG_DOWNLOAD_DIR from user-dirs.dirs, else ~/Downloads.
fn download_dir() -> Option<PathBuf> {
    let home = home()?;
    let from_xdg = std::fs::read_to_string(config_dir()?.join("user-dirs.dirs"))
        .ok()
        .and_then(|text| {
            text.lines().find_map(|l| {
                let v = l
                    .trim()
                    .strip_prefix("XDG_DOWNLOAD_DIR=")?
                    .trim_matches('"');
                Some(match v.strip_prefix("$HOME") {
                    Some(rest) => home.join(rest.trim_start_matches('/')),
                    None => PathBuf::from(v),
                })
            })
        });
    Some(from_xdg.unwrap_or_else(|| home.join("Downloads")))
}

fn short_hostname() -> String {
    nix::unistd::gethostname()
        .ok()
        .and_then(|h| h.into_string().ok())
        .map(|h| h.split('.').next().unwrap_or_default().to_string())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "Linux".into())
}

fn autostart_path() -> Option<PathBuf> {
    Some(config_dir()?.join("autostart/io.github.t4t5.Owly.Tray.desktop"))
}

fn set_autostart(on: bool) -> std::io::Result<()> {
    let path = autostart_path().ok_or_else(|| std::io::Error::other("no HOME"))?;
    if !on {
        return match std::fs::remove_file(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            r => r,
        };
    }
    let exe = std::env::current_exe()?;
    std::fs::create_dir_all(path.parent().unwrap())?;
    std::fs::write(
        &path,
        format!(
            "[Desktop Entry]\nType=Application\nName=Owly AirDrop\nComment=Receive AirDrop from your own iPhone\nExec={} tray\nIcon=document-share\nTerminal=false\nX-GNOME-Autostart-enabled=true\n",
            exe.display()
        ),
    )
}

/// What the receiver is doing, as the icon shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Phase {
    Off,
    Starting,
    On,
    /// A transfer from this sender is under way.
    Receiving(String),
    Stopping,
}

enum Cmd {
    Toggle,
    OpenFolder,
    Autostart(bool),
    Quit,
}

struct Tray {
    phase: Phase,
    /// Why it's off, when it stopped on its own or couldn't start.
    problem: Option<String>,
    /// Whether Wi-Fi goes down while receiving: exclusive and active-monitor
    /// modes take the station.
    takes_wifi: bool,
    autostart: bool,
    name: String,
    cmd: mpsc::UnboundedSender<Cmd>,
}

impl Tray {
    fn receiving(&self) -> bool {
        !matches!(self.phase, Phase::Off | Phase::Stopping)
    }
}

impl ksni::Tray for Tray {
    fn id(&self) -> String {
        "owly".into()
    }

    fn title(&self) -> String {
        "AirDrop".into()
    }

    fn category(&self) -> ksni::Category {
        ksni::Category::Communications
    }

    fn icon_pixmap(&self) -> Vec<Icon> {
        let color = match self.phase {
            Phase::Off | Phase::Stopping if self.problem.is_some() => Color::Problem,
            Phase::Off | Phase::Stopping => Color::Off,
            Phase::Starting | Phase::On => Color::On,
            Phase::Receiving(_) => Color::Busy,
        };
        [22, 32, 48, 64].iter().map(|&s| icon(s, color)).collect()
    }

    fn tool_tip(&self) -> ToolTip {
        let description = match &self.phase {
            Phase::Off => self
                .problem
                .clone()
                .unwrap_or_else(|| "Off. Click to receive from your iPhone.".into()),
            Phase::Starting => "Starting...".into(),
            Phase::On if self.takes_wifi => format!(
                "Your iPhone can AirDrop to \"{}\". Wi-Fi is off until you turn this off.",
                self.name
            ),
            Phase::On => format!("Your iPhone can AirDrop to \"{}\".", self.name),
            Phase::Receiving(from) => format!("Receiving from {from}..."),
            Phase::Stopping => "Turning off, giving Wi-Fi back...".into(),
        };
        ToolTip {
            title: "AirDrop".into(),
            description,
            ..Default::default()
        }
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        let _ = self.cmd.send(Cmd::Toggle);
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let label = if self.takes_wifi {
            "Receive AirDrop (turns Wi-Fi off)"
        } else {
            "Receive AirDrop"
        };
        vec![
            CheckmarkItem {
                label: label.into(),
                checked: self.receiving(),
                enabled: !matches!(self.phase, Phase::Starting | Phase::Stopping),
                activate: Box::new(|t: &mut Self| {
                    let _ = t.cmd.send(Cmd::Toggle);
                }),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "Open Downloads".into(),
                icon_name: "folder-download".into(),
                activate: Box::new(|t: &mut Self| {
                    let _ = t.cmd.send(Cmd::OpenFolder);
                }),
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            CheckmarkItem {
                label: "Start at login".into(),
                checked: self.autostart,
                activate: Box::new(|t: &mut Self| {
                    t.autostart = !t.autostart;
                    let _ = t.cmd.send(Cmd::Autostart(t.autostart));
                }),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "Quit".into(),
                icon_name: "application-exit".into(),
                activate: Box::new(|t: &mut Self| {
                    let _ = t.cmd.send(Cmd::Quit);
                }),
                ..Default::default()
            }
            .into(),
        ]
    }
}

#[derive(Clone, Copy)]
enum Color {
    Off,
    On,
    Busy,
    Problem,
}

/// AirDrop's look in a few lines: a dot and two rings around it.
fn icon(size: i32, color: Color) -> Icon {
    let (r, g, b, a) = match color {
        Color::Off => (0x90, 0x90, 0x90, 0.85),
        Color::On => (0x1e, 0x88, 0xe5, 1.0),
        Color::Busy => (0x2e, 0xb8, 0x5c, 1.0),
        Color::Problem => (0xe0, 0x6c, 0x00, 1.0),
    };
    let s = size as f32;
    let c = s / 2.0;
    let stroke = (s / 11.0).max(1.6);
    let shapes = [(0.0, s * 0.13), (s * 0.27, stroke), (s * 0.43, stroke)];
    let mut data = Vec::with_capacity((size * size * 4) as usize);
    for y in 0..size {
        for x in 0..size {
            let d = ((x as f32 + 0.5 - c).powi(2) + (y as f32 + 0.5 - c).powi(2)).sqrt();
            let coverage = shapes
                .iter()
                .map(|&(radius, width)| {
                    let edge = if radius == 0.0 {
                        d - width
                    } else {
                        (d - radius).abs() - width / 2.0
                    };
                    (0.5 - edge).clamp(0.0, 1.0)
                })
                .fold(0.0f32, f32::max);
            data.extend_from_slice(&[(coverage * a * 255.0) as u8, r, g, b]);
        }
    }
    Icon {
        width: size,
        height: size,
        data,
    }
}

/// Status from a session, for the icon and notifications.
enum Status {
    Phase(Phase),
    /// It stopped, or never started, for this reason.
    Stopped(String),
}

struct Session {
    stop: oneshot::Sender<()>,
    done: tokio::task::JoinHandle<()>,
}

pub async fn run(bus: Option<String>) -> Result<ExitCode, String> {
    // rustls needs a crypto provider chosen; ring is owly-cli's.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let session_bus = zbus::Connection::session()
        .await
        .map_err(|e| format!("no session bus: {e}"))?;
    // Through the bus itself: this connection serves no objects, so
    // zbus's own request_name would warn about one.
    let dbus = zbus::fdo::DBusProxy::new(&session_bus)
        .await
        .map_err(|e| format!("no session bus: {e}"))?;
    let name = zbus::names::WellKnownName::try_from(BUS_NAME).expect("a valid bus name");
    let flags = zbus::fdo::RequestNameFlags::DoNotQueue.into();
    if !matches!(
        dbus.request_name(name, flags).await,
        Ok(zbus::fdo::RequestNameReply::PrimaryOwner)
    ) {
        eprintln!("owly tray is already running");
        return Ok(ExitCode::SUCCESS);
    }
    let notifier = Notifier::new(session_bus.clone())
        .await
        .map_err(|e| format!("notifications: {e}"))?;

    let settings = load_settings();
    let name = settings
        .as_ref()
        .ok()
        .and_then(|s| s.name.clone())
        .unwrap_or_else(short_hostname);
    let takes_wifi = takes_wifi(bus.as_deref()).await;
    let (cmd_tx, mut cmds) = mpsc::unbounded_channel();
    let tray = Tray {
        phase: Phase::Off,
        problem: settings.err(),
        takes_wifi,
        autostart: autostart_path().is_some_and(|p| p.exists()),
        name,
        cmd: cmd_tx,
    };
    let handle = tray
        .assume_sni_available(true)
        .spawn()
        .await
        .map_err(|e| format!("can't show a tray icon: {e}"))?;

    let (status_tx, mut statuses) = mpsc::unbounded_channel();
    let mut session: Option<Session> = None;
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| e.to_string())?;
    let mut quitting = false;
    loop {
        tokio::select! {
            Some(cmd) = cmds.recv() => match cmd {
                Cmd::Toggle if session.is_none() => {
                    match load_settings() {
                        Ok(settings) => {
                            let name = settings.name.clone().unwrap_or_else(short_hostname);
                            handle.update(|t| { t.problem = None; t.name = name; t.phase = Phase::Starting; }).await;
                            let (stop, stopped) = oneshot::channel();
                            let done = tokio::spawn(receive(bus.clone(), settings, stopped, status_tx.clone(), notifier.clone()));
                            session = Some(Session { stop, done });
                        }
                        Err(problem) => {
                            notifier.send("AirDrop isn't set up", &problem, None, false).await;
                            handle.update(|t| t.problem = Some(problem)).await;
                        }
                    }
                }
                Cmd::Toggle => {
                    if let Some(s) = session.take() {
                        handle.update(|t| t.phase = Phase::Stopping).await;
                        let _ = s.stop.send(());
                        let _ = s.done.await;
                    }
                }
                Cmd::OpenFolder => {
                    let dir = load_settings().ok().and_then(|s| s.dir).or_else(download_dir);
                    if let Some(dir) = dir {
                        crate::notify::open(dir.as_os_str());
                    }
                }
                Cmd::Autostart(on) => {
                    if let Err(e) = set_autostart(on) {
                        notifier.send("Couldn't change Start at login", &e.to_string(), None, false).await;
                    }
                }
                Cmd::Quit => quitting = true,
            },
            Some(status) = statuses.recv() => match status {
                Status::Phase(phase) => { handle.update(|t| t.phase = phase).await; }
                Status::Stopped(problem) => {
                    session = None;
                    notifier.send("AirDrop is off", &problem, None, true).await;
                    handle.update(|t| { t.phase = Phase::Off; t.problem = Some(problem); }).await;
                }
            },
            _ = tokio::signal::ctrl_c() => quitting = true,
            _ = term.recv() => quitting = true,
        }
        if quitting {
            if let Some(s) = session.take() {
                handle.update(|t| t.phase = Phase::Stopping).await;
                let _ = s.stop.send(());
                let _ = s.done.await;
            }
            handle.shutdown().await;
            return Ok(ExitCode::SUCCESS);
        }
    }
}

/// Whether the radio's mode takes Wi-Fi down, from owlyd's probe.
async fn takes_wifi(bus: Option<&str>) -> bool {
    let Ok(conn) = api::connect(bus).await else {
        return true;
    };
    let Ok(radio) = api::radio(&conn).await else {
        return true;
    };
    let Ok(json) = radio.probe().await else {
        return true;
    };
    let mode = serde_json::from_str::<serde_json::Value>(&json)
        .ok()
        .and_then(|v| v["mode"].as_str().map(str::to_string));
    !matches!(mode.as_deref(), Some("shared" | "concurrent"))
}

/// One time on: the radio, the receiver and its announcements, until
/// `stop` or the radio goes down. Always gives the radio and Wi-Fi back.
async fn receive(
    bus: Option<String>,
    settings: Settings,
    stop: oneshot::Receiver<()>,
    status: mpsc::UnboundedSender<Status>,
    notifier: Notifier,
) {
    let say = |s: Status| {
        let _ = status.send(s);
    };
    let conn = match api::connect(bus.as_deref()).await {
        Ok(c) => c,
        Err(e) => return say(Status::Stopped(format!("owlyd can't be reached ({e})."))),
    };
    let radio = match RadioProxy::new(&conn).await {
        Ok(r) => r,
        Err(e) => return say(Status::Stopped(format!("owlyd can't be reached ({e})."))),
    };
    let Ok(states) = radio.receive_radio_state().await else {
        return say(Status::Stopped("owlyd's state can't be followed.".into()));
    };
    let before = tokio::task::spawn_blocking(wifi::active)
        .await
        .unwrap_or_default();
    let (lease, link) = match radio.acquire(0).await {
        Ok(l) => l,
        Err(e) => {
            let (_, why) = crate::radio::exit_code(&e);
            return say(Status::Stopped(why));
        }
    };
    // In a task of its own, so that if it panics the radio and Wi-Fi are
    // still given back, and the icon says why.
    let served = tokio::spawn(serve(
        settings,
        link,
        states,
        lease,
        stop,
        status.clone(),
        notifier,
    ))
    .await;
    let result = served.unwrap_or_else(|e| Err(format!("Owly hit a bug: {e}")));
    let _ = radio.release(lease).await;
    wifi::restore(before).await;
    match result {
        Ok(()) => say(Status::Phase(Phase::Off)),
        Err(problem) => say(Status::Stopped(problem)),
    }
}

async fn serve(
    settings: Settings,
    link: HashMap<String, zbus::zvariant::OwnedValue>,
    mut states: api::StateChangedStream,
    lease: u64,
    mut stop: oneshot::Receiver<()>,
    status: mpsc::UnboundedSender<Status>,
    notifier: Notifier,
) -> Result<(), String> {
    let say = |s: Status| {
        let _ = status.send(s);
    };
    let link = LinkInfo::from_dict(&link).ok_or("owlyd didn't say which link is up")?;
    let iface = {
        let deadline = tokio::time::Instant::now() + ADDRESS_WAIT;
        loop {
            match Interface::lookup(&link.interface) {
                Ok(i) => break i,
                Err(e) if tokio::time::Instant::now() >= deadline => return Err(e.to_string()),
                Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
            }
        }
    };
    let dir = settings
        .dir
        .clone()
        .or_else(download_dir)
        .ok_or("no Downloads folder")?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;

    let state = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| home().map(|h| h.join(".local/state")))
        .ok_or("no HOME")?
        .join("owly");
    let identity = Identity::load_or_generate(&state).map_err(|e| e.to_string())?;
    let name = settings.name.clone().unwrap_or_else(short_hostname);
    let mut config = Config::new(name);
    config.model_name = "Linux".into();
    let owner = Owner::new(&settings.me);
    let anchors = Anchors::apple();
    config.visibility = Visibility::ContactsOnly(Arc::new(move |record| {
        let Some(record) = record else {
            return false;
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default();
        match Record::verify(record, &anchors, now) {
            Ok(r) => r.matches(&owner),
            Err(e) => {
                tracing::info!("a sender's record didn't verify: {e}");
                false
            }
        }
    }));
    let addr = SocketAddrV6::new(iface.addr, RECEIVE_PORT, 0, iface.index);
    let (receiver, mut events) = Receiver::bind(addr, &identity, Options::new(config, dir))
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(receiver.run());
    let service_id = interface_service_id(iface.addr);
    let _registration = Mdns::new(iface.index)
        .with_burst(burst(link.announce))
        .register(Service {
            instance: service_id.clone(),
            host: format!("owly-{service_id}"),
            port: RECEIVE_PORT,
            addr: iface.addr,
            flags: FLAGS,
        })
        .await
        .map_err(|e| e.to_string())?;
    say(Status::Phase(Phase::On));

    let mut senders: HashMap<u64, String> = HashMap::new();
    loop {
        tokio::select! {
            _ = &mut stop => return Ok(()),
            Some(s) = states.next() => {
                if let Ok(a) = s.args()
                    && a.lease == lease
                    && a.state == "idle"
                {
                    return Err(format!("The radio went down: {}", a.reason));
                }
            }
            event = events.recv() => {
                let Some(event) = event else {
                    return Err("The receiver stopped.".into());
                };
                match event {
                    ReceiverEvent::Discovered { .. } => {}
                    // Contacts Only lets only the owner's devices this far,
                    // so this is ASK-6's accept.
                    ReceiverEvent::Request(request) => {
                        let from = match request.ask.sender_computer_name.as_str() {
                            "" => "your iPhone".to_string(),
                            name => name.to_string(),
                        };
                        say(Status::Phase(Phase::Receiving(from.clone())));
                        senders.insert(request.id, from);
                        request.accept();
                    }
                    ReceiverEvent::Withdrawn { id } => {
                        senders.remove(&id);
                        say(Status::Phase(Phase::On));
                    }
                    ReceiverEvent::Urls { id, urls } => {
                        let from = senders.remove(&id).unwrap_or_default();
                        for url in urls {
                            notifier
                                .send(&format!("Link from {from}"), &url, Some(Target::Url(url.clone())), false)
                                .await;
                        }
                        say(Status::Phase(Phase::On));
                    }
                    ReceiverEvent::Received { id, paths } => {
                        let from = senders.remove(&id).unwrap_or_default();
                        let names: Vec<String> = paths
                            .iter()
                            .filter_map(|p| p.file_name())
                            .map(|n| n.to_string_lossy().into_owned())
                            .collect();
                        let summary = match names.len() {
                            1 => format!("Received from {from}"),
                            n => format!("Received {n} items from {from}"),
                        };
                        let target = paths.first().cloned().map(Target::Path);
                        notifier.send(&summary, &names.join(", "), target, false).await;
                        say(Status::Phase(Phase::On));
                    }
                    ReceiverEvent::Failed { id, reason } => {
                        let from = senders.remove(&id).unwrap_or_default();
                        notifier
                            .send(&format!("Transfer from {from} failed"), &reason, None, false)
                            .await;
                        say(Status::Phase(Phase::On));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_need_an_identifier_and_reject_typos() {
        let s: Settings = toml::from_str("me = [\"+1 555 555 0100\"]\nname = \"PC\"").unwrap();
        assert_eq!(s.name.as_deref(), Some("PC"));
        assert!(toml::from_str::<Settings>("mee = []").is_err());
    }

    #[test]
    fn icons_are_argb_of_their_size() {
        for size in [22, 64] {
            let i = icon(size, Color::On);
            assert_eq!(i.data.len(), (size * size * 4) as usize);
            // The centre is the dot, opaque; a corner is clear.
            let centre = ((size / 2 * size + size / 2) * 4) as usize;
            assert_eq!(i.data[centre], 255);
            assert_eq!(i.data[0], 0);
        }
    }
}
