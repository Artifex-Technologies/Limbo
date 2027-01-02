//! `limbo view FILE [--internet]` (LIM-73): a stranger's file in a guest of its own that is gone with its window (crate::views). This runs
//! as the person: the file goes from their hands into the guest by ssh, with a key pair made for this one time, and the window comes back
//! through waypipe on a Wayland socket that the compositor marks and lets no clipboard and no drag through (crate::marks). The guest lives
//! as long as the connection to the service stays open, which ends with this process however that ends.
//!
//! `limbo viewer open KEY` is its other half with `--internet`: root's, behind the password window, asked for each time.

use super::commands::{self, Fail, Io};
use super::flags::{self, FlagSet};
use super::{goexec, open};
use crate::gojson::{self, Obj, Value};
use crate::gotext::quote;
use crate::osuser;
use crate::quarantine;
use crate::viewer::{self, Viewer};
use crate::wine::record::clean;
use crate::{manifest, marks, sys, views};
use std::fs::File;
use std::io::{BufRead, BufReader, IsTerminal, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::os::fd::AsFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const USAGE: &str = "usage: limbo view [--internet] FILE   (opens FILE in a throwaway guest, which is deleted when you close its window)";
/// What the desktop writes at the guest's windows.
const NAME: &str = "throwaway";
/// The largest file: the guest has a disk of 20 GB, and films are the only ones that come near.
const LARGEST: u64 = 8 << 30;
const ANSWERS: Duration = Duration::from_secs(60);
/// A guest whose program shows no window for that long is of no use.
const SHOWS: Duration = Duration::from_secs(120);
/// A picture of a window that waypipe has here is larger than this; its other shared memory (a keymap, a pointer) is smaller.
const PICTURE: u64 = 200 << 10;

pub fn run(args: &[String], io: &mut Io) -> Result<(), Fail> {
    let mut fs = FlagSet::new("view");
    fs.bool("internet", false, "let the guest use the internet; this asks for your password each time");
    fs.bool("times", false, "print how long each step took");
    let mut stderr = vec![];
    let r = flags::parse_interspersed(&mut fs, args.to_vec(), &mut stderr);
    let _ = io.err.write_all(&stderr);
    let pos = r.map_err(Fail::Msg)?;
    let [file] = &pos[..] else { return Err(USAGE.into()) };
    if io.euid == 0 {
        return Err("view: run this without sudo, so the window opens on your desktop".into());
    }
    let seen = std::io::stderr().is_terminal();
    let mut shown = false;
    let r = view(file, fs.is_true("internet"), fs.is_true("times"), seen, &mut shown, io);
    if let (Err(e), false) = (&r, seen) {
        open::notify(if shown { "The throwaway guest has ended" } else { "Couldn't open the file" }, &cap(e));
    }
    r.map_err(|e| Fail::Msg(format!("view: {e}")))
}

fn view(file: &str, internet: bool, times: bool, seen: bool, shown: &mut bool, io: &mut Io) -> Result<(), String> {
    let began = Instant::now();
    let step = |io: &mut Io, what: &str| {
        if times {
            let _ = writeln!(io.err, "{:6} ms  {what}", began.elapsed().as_millis());
        }
    };
    let content = whole_file(file)?;
    let name = plain_name(file);
    if Viewer::load(viewer::FILE)?.is_none() {
        return Err("the viewer image isn't set up yet. Set it up once with: limbo viewer setup".into());
    }
    goexec::look_path("waypipe").map_err(|_| "waypipe, which shows the guest's window, isn't installed. Run: sudo limbo setup")?;
    let (tell, news) = mpsc::channel();
    signals().pass_on(tell.clone());
    let (socket, why) = marks::socket(NAME, marks::color(NAME, ""), true, io.env);
    let socket = socket.ok_or_else(|| {
        let why = why.unwrap_or_else(|| "there is no Wayland desktop".into());
        format!(
            "the window needs a desktop that keeps the guest away from your clipboard, such as Yggdrasil ({})",
            why.trim_start_matches("limbo: ")
        )
    })?;
    marks::closed(&socket)?;
    let keys = Keys::new(&(io.env)("XDG_RUNTIME_DIR"))?;
    if !seen {
        open::notify(
            &format!("Opening {name} in a throwaway guest"),
            "Changes aren't saved, and the guest is deleted when you close the window.",
        );
    } else {
        let _ = writeln!(
            io.err,
            "Opening {name} in a throwaway guest. Changes aren't saved, and the guest is deleted when you close the window."
        );
    }
    let (at, _guest) = with_file(content, &name, &keys, internet, &tell, &news, &mut |what| step(io, what))?;
    let mut waypipe = Command::new("waypipe");
    marks::on_socket(&mut waypipe, Some(&socket));
    // (the guest has no graphics card, and nothing of it is to reach this one's driver)
    waypipe.args(["--no-gpu", "ssh"]).args(keys.ssh(&at)).arg(format!("{} \"$HOME/\"{}", viewer::OPEN, quoted(&name)));
    waypipe.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped());
    let mut window = Window::start(waypipe)?;
    let (mut before, mut asks) = (false, None);
    let end = window.wait(&news, Some(SHOWS), &mut |what| {
        match what {
            News::Shown => {
                *shown = true;
                step(io, "its window is there");
            }
            // (without a window there is nothing to look at)
            News::Held(_) if !*shown => {
                before = true;
                return false;
            }
            News::Held(level) => say_held(&level, seen, io, &tell, &mut asks),
            _ => {}
        }
        true
    })?;
    match end {
        None if before => Err(HELD_BEFORE.into()),
        None => Ok(()),
        Some(end) if !*shown => Err(format!("the app in the guest closed without showing a window ({end}): {}", window.said())),
        // (ssh's own failure; what a viewer ends with says nothing)
        Some(end) if end.code() == Some(255) => Err(format!("the connection to the guest was lost: {}", window.said())),
        Some(_) => Ok(()),
    }
}

/// Starts a guest that has the file: where it is, and what it lives by.
pub(super) fn with_file(
    content: File,
    name: &str,
    keys: &Keys,
    internet: bool,
    tell: &Sender<News>,
    news: &Receiver<News>,
    step: &mut dyn FnMut(&str),
) -> Result<(At, Box<dyn Send>), String> {
    let (at, held) = started(keys, internet, tell, news, step)?;
    let put = format!("umask 077 && cat > \"$HOME/\"{0} && chmod 400 \"$HOME/\"{0}", quoted(name));
    let mut ssh = Command::new("ssh");
    ssh.args(keys.ssh(&at)).arg(put).stdin(content).stdout(Stdio::null()).stderr(Stdio::piped());
    let mut ssh = Window::start(ssh)?;
    let mut dangerous = false;
    let end = ssh.wait(news, None, &mut |what| {
        dangerous |= matches!(what, News::Held(_));
        !dangerous
    })?;
    let end = end.ok_or(if dangerous { HELD_BEFORE } else { STOPPED })?;
    if !end.success() {
        return Err(format!("couldn't copy the file to the guest: {}", ssh.said()));
    }
    step("it has the file");
    Ok((at, held))
}

/// Starts a guest that answers: where it is, and what it lives by.
pub(super) fn started(
    keys: &Keys,
    internet: bool,
    tell: &Sender<News>,
    news: &Receiver<News>,
    step: &mut dyn FnMut(&str),
) -> Result<(At, Box<dyn Send>), String> {
    // (the password can take its time, and a signal must end that too)
    let (key, answer) = (keys.make()?, tell.clone());
    std::thread::spawn(move || {
        let guest = if internet { Guest::with_password(&key) } else { Guest::ask(commands::USER_SOCK, &key, manifest::NET_NONE) };
        let _ = answer.send(News::Guest(guest));
    });
    let guest = loop {
        match news.recv() {
            Ok(News::Guest(g)) => break g?,
            Ok(News::Stop) | Err(_) => return Err(STOPPED.into()),
            Ok(_) => {}
        }
    };
    let (at, held) = guest.listen(tell.clone())?;
    step("the guest was started");
    keys.pin(&at)?;
    answers(&at, news)?;
    step("it answers");
    Ok((at, held))
}

pub(super) const STOPPED: &str = "stopped";
pub(super) const HELD_BEFORE: &str = "the guest was held as dangerous before it showed anything";

/// A guest that is held can still be looked at. One that is cut off altogether does not hear that its window was closed, so the person
/// gets another way to end it. No level: it is free again.
fn say_held(level: &str, seen: bool, io: &mut Io, tell: &Sender<News>, asks: &mut Option<Asks>) {
    if level.is_empty() {
        *asks = None;
        let free = "Its window works again.";
        if seen {
            let _ = writeln!(io.err, "The guest is no longer held. {free}");
        } else {
            open::notify("The throwaway guest is no longer held", free);
        }
        return;
    }
    let frozen = level != quarantine::LEVEL_RESTRICT;
    let what = match frozen {
        true => "Its window is frozen, but you can still look at it. When you end the guest, nothing from it is kept.",
        false => "It's cut off from the network, but you can still look at it. When you close its window, nothing from the guest is kept.",
    };
    if seen {
        let _ = writeln!(io.err, "The guest is held as dangerous. {what}{}", if frozen { " To end it, press Ctrl+C." } else { "" });
    } else if !frozen {
        open::notify(HELD, what);
    } else {
        *asks = Some(Asks::start(what, tell.clone()));
    }
}

const HELD: &str = "The throwaway guest is held as dangerous";
const ASKS_AGAIN: Duration = Duration::from_secs(120);

/// The notification with the button. It comes again when it was only dismissed, and is taken back when this goes.
struct Asks(Arc<Mutex<Asked>>);

#[derive(Default)]
struct Asked {
    over: bool,
    /// its guard's input: once that is closed, the guard ends it
    up: Option<ChildStdin>,
}

impl Asks {
    fn start(what: &'static str, tell: Sender<News>) -> Asks {
        let state = Arc::new(Mutex::new(Asked::default()));
        let s = state.clone();
        std::thread::spawn(move || {
            while let Some(end) = asks_to_end(what, &s) {
                if end {
                    let _ = tell.send(News::Stop);
                    break;
                }
                std::thread::sleep(ASKS_AGAIN);
            }
        });
        Asks(state)
    }
}

impl Drop for Asks {
    fn drop(&mut self) {
        let mut s = self.0.lock().unwrap_or_else(|e| e.into_inner());
        s.over = true;
        s.up = None;
    }
}

/// Whether the person wants to end it; None: nobody can be asked, or it is over.
fn asks_to_end(what: &str, state: &Mutex<Asked>) -> Option<bool> {
    let mut c = Command::new("notify-send");
    c.args(["--app-name=Limbo", "--icon=computer", "--urgency=critical", "--action=end=End the guest", "--", HELD, what]);
    c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    let mut asked = {
        let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
        if s.over {
            return None;
        }
        let mut asked = Window::start(c).ok()?;
        s.up = asked.guard.stdin.take();
        asked
    };
    let mut said = String::new();
    asked.child.stdout.take()?.take(100).read_to_string(&mut said).ok()?;
    let ended = asked.child.wait().ok()?.success();
    let over = state.lock().unwrap_or_else(|e| e.into_inner()).over;
    (ended && !over).then(|| said.trim() == "end")
}

/// The file, open, and nothing that waits or never ends.
pub(super) fn whole_file(path: &str) -> Result<File, String> {
    let f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(path);
    let f = f.map_err(|e| sys::go_path_error("open", path, &e))?;
    let m = f.metadata().map_err(|e| sys::go_path_error("stat", path, &e))?;
    if !m.is_file() {
        return Err(format!("{} isn't a file", quote(path)));
    }
    if m.len() > LARGEST {
        return Err(format!("{} is larger than {} GiB, which is too big for the guest", quote(path), LARGEST >> 30));
    }
    Ok(f)
}

/// The file's name in the guest and in what is said: a stranger's too, so no control characters, no option, nothing hidden, not too long.
/// Its end stays, by which some programs know it.
pub(super) fn plain_name(path: &str) -> String {
    let base = whole_name(path);
    let long = base.chars().count();
    let name: String =
        if long <= 80 { base } else { base.chars().take(50).chain("…".chars()).chain(base.chars().skip(long - 25)).collect() };
    if name.is_empty() {
        "file".into()
    } else {
        name
    }
}

/// The same, however long it is.
pub(super) fn whole_name(path: &str) -> String {
    let base = clean(sys::base(path).as_bytes(), 1024).replace(['/', '\\'], "_");
    base.trim_start_matches(['-', '.', ' ']).into()
}

/// One word for the guest's shell.
pub(super) fn quoted(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// Where the guest is, as the service says.
#[derive(Debug, PartialEq)]
pub(super) struct At {
    guest: String,
    address: Ipv4Addr,
    host_key: String,
}

/// A text of the line's object.
fn text(line: &str, key: &str) -> Option<String> {
    let Ok(Value::Object(m)) = gojson::parse(line.as_bytes()) else { return None };
    m.into_iter().find_map(|(k, v)| match v {
        Value::String(v) if k == key => Some(v),
        _ => None,
    })
}

fn at(line: &str) -> Result<At, String> {
    let wrong = || format!("this version of limbo can't read the answer of Limbo's service: {}", clean(line.as_bytes(), 200));
    let get = |k: &str| text(line, k).unwrap_or_default();
    let (guest, host_key) = (get("guest"), get("host_key"));
    match get("address").parse() {
        Ok(address) if manifest::name_ok(&guest) && manifest::host_key_ok(&host_key) => Ok(At { guest, address, host_key }),
        _ => Err(wrong()),
    }
}

/// What happens while the window is open.
pub(super) enum News {
    /// A signal: this process is to end.
    Stop,
    /// The service has taken the guest down.
    Down,
    /// The service's connection is closed.
    Gone,
    /// Its hold's level.
    Held(String),
    Shown,
    /// The service's answer.
    Guest(Result<Guest, String>),
    /// What the guest sends is of no use (cli/harmless.rs).
    Useless,
}

/// This side of the service's connection. Once it is closed the service takes the guest down, says so ([`News::Down`]) and
/// closes its own ([`News::Gone`]).
struct Held(UnixStream);

impl Drop for Held {
    fn drop(&mut self) {
        let _ = self.0.shutdown(std::net::Shutdown::Write);
    }
}

/// The connection that the guest lives by.
pub(super) struct Guest {
    lines: Box<dyn BufRead + Send>,
    held: Box<dyn Send>,
}

impl Guest {
    fn ask(sock: &str, key: &str, network: &str) -> Result<Guest, String> {
        Guest::ask_for("", sock, key, network)
    }

    fn ask_for(by: &str, sock: &str, key: &str, network: &str) -> Result<Guest, String> {
        let s = UnixStream::connect(sock).map_err(|e| match e.kind() {
            std::io::ErrorKind::PermissionDenied => {
                "your account isn't in the limbo-users group, so it can't use Limbo. Join it (sudo gpasswd -a $USER limbo-users), then log out and sign in again".into()
            }
            _ => format!("Limbo's service isn't responding ({}). To start it: sudo systemctl start limbo", sys::go_err(&e)),
        })?;
        let body = Obj::new().str("key", key).str("network", network);
        let body = if by.is_empty() { body } else { body.str("by", by) }.end();
        let head =
            format!("POST /v1/views HTTP/1.1\r\nHost: limbo\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n", body.len());
        let failed = |e: std::io::Error| format!("the connection to Limbo's service was lost: {}", sys::go_err(&e));
        (&s).write_all((head + &body).as_bytes()).map_err(failed)?;
        let mut r = BufReader::new(s.try_clone().map_err(failed)?);
        let mut line = String::new();
        r.read_line(&mut line).map_err(failed)?;
        let status = line.split(' ').nth(1).unwrap_or_default().to_string();
        while !line.trim_end().is_empty() {
            line.clear();
            r.read_line(&mut line).map_err(failed)?;
        }
        if status == "200" {
            return Ok(Guest { lines: Box::new(r), held: Box::new(Held(s)) });
        }
        let mut body = vec![];
        let _ = r.take(64 << 10).read_to_end(&mut body);
        Err(refused(&body))
    }

    /// The same as root, who asks for a guest with the internet, behind the password window. It ends when its input does.
    fn with_password(key: &str) -> Result<Guest, String> {
        let exe = std::env::current_exe().map_err(|e| format!("couldn't find limbo's own path: {e}"))?;
        let mut c = Command::new("pkexec");
        c.arg(exe).args(["viewer", "open", key]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        own_signals(&mut c);
        let mut child = c.spawn().map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => "couldn't ask for your password, because pkexec isn't installed (sudo pacman -S polkit)".into(),
            _ => format!("pkexec: {e}"),
        })?;
        let mut lines = BufReader::new(child.stdout.take().expect("piped"));
        if lines.fill_buf().map_or(true, |b| b.is_empty()) {
            let mut why = String::new();
            let _ = child.stderr.take().expect("piped").take(4 << 10).read_to_string(&mut why);
            return Err(match child.wait().ok().and_then(|s| s.code()) {
                // pkexec's own: the window was closed or the action is not allowed, the password was wrong
                Some(126 | 127) => "no password was entered. Opening a file with internet access needs it each time".into(),
                _ => clean(why.trim_start_matches("limbo: viewer open: ").as_bytes(), 500),
            });
        }
        Ok(Guest { lines: Box::new(lines), held: Box::new(child.stdin.take()) })
    }

    /// Where the guest is; what comes after that is news. The guest goes when the second thing does.
    fn listen(mut self, tell: Sender<News>) -> Result<(At, Box<dyn Send>), String> {
        let mut line = String::new();
        self.lines.read_line(&mut line).map_err(|e| sys::go_err(&e))?;
        let at = at(&line)?;
        std::thread::spawn(move || {
            let mut line = String::new();
            while self.lines.read_line(&mut line).is_ok_and(|n| n > 0) {
                if let Some(level) = text(&line, "held") {
                    let _ = tell.send(News::Held(level));
                } else if line == views::GONE {
                    let _ = tell.send(News::Down);
                }
                line.clear();
            }
            let _ = tell.send(News::Gone);
        });
        Ok((at, self.held))
    }
}

fn refused(body: &[u8]) -> String {
    let Ok(Value::Object(m)) = gojson::parse(body) else { return format!("Limbo's service said: {}", clean(body, 300)) };
    let get = |k: &str| m.iter().find_map(|(key, v)| matches!(v, Value::String(_) if key == k).then_some(v));
    match (get("message"), get("remedy"), get("error")) {
        (Some(Value::String(m)), Some(Value::String(r)), _) => format!("{m}. {}", cap(r)),
        (.., Some(Value::String(e))) => e.clone(),
        _ => "Limbo's service didn't allow it".into(),
    }
}

pub(super) fn cap(s: &str) -> String {
    let mut c = s.chars();
    c.next().map_or_else(String::new, |f| f.to_uppercase().chain(c).collect())
}

/// `limbo viewer open KEY`, as root: the guest with the internet, its lines on the output, until the input ends.
pub fn open_for(key: &str, io: &mut Io) -> Result<(), Fail> {
    let failed = |e: String| Fail::Msg(format!("viewer open: {e}"));
    // the account that the password window was for
    let by = osuser::lookup_id(&(io.env)("PKEXEC_UID")).map(|u| u.0).unwrap_or_else(|| (io.env)("SUDO_USER"));
    // (std's own input is locked by whoever called this)
    let mut input = File::from(std::io::stdin().as_fd().try_clone_to_owned().map_err(|e| failed(sys::go_err(&e)))?);
    let guest = Guest::ask_for(&by, commands::ADMIN_SOCK, key, manifest::NET_INTERNET_ONLY).map_err(failed)?;
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut input, &mut std::io::sink());
        // (the connection goes with this process, and the guest with the connection)
        std::process::exit(0);
    });
    let _held = guest.held;
    let mut lines = guest.lines;
    let mut line = String::new();
    while lines.read_line(&mut line).is_ok_and(|n| n > 0) {
        if io.out.write_all(line.as_bytes()).and_then(|()| io.out.flush()).is_err() {
            break;
        }
        line.clear();
    }
    Ok(())
}

/// The key pair of this one guest, in memory and never on the disk, and gone with this.
pub(super) struct Keys {
    dir: String,
    _lock: sys::FileLock,
}

impl Keys {
    pub(super) fn new(runtime: &str) -> Result<Keys, String> {
        if !runtime.starts_with('/') || !std::path::Path::new(runtime).is_dir() {
            return Err("XDG_RUNTIME_DIR isn't set, so there is no place in memory for the guest's key".into());
        }
        let all = sys::join(&[runtime, "limbo-view"]);
        let made = |d: &str, r: std::io::Result<()>| r.map_err(|e| sys::go_path_error("mkdir", d, &e));
        made(&all, std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&all))?;
        // what one that was killed left (one after the other: a folder that is not locked is nobody's then)
        let turn = sys::join(&[runtime, "limbo-view.lock"]);
        let _turn = sys::lock_file(&turn).map_err(|e| sys::go_path_error("open", &turn, &e))?;
        for (name, _) in sys::read_dir_sorted(&all).unwrap_or_default() {
            let dir = sys::join(&[&all, &name]);
            if sys::try_lock_file(&sys::join(&[&dir, "lock"])).is_ok_and(|l| l.is_some()) {
                let _ = std::fs::remove_dir_all(&dir);
            }
        }
        let dir = sys::join(&[&all, &sys::rand_hex(8)]);
        made(&dir, std::fs::DirBuilder::new().mode(0o700).create(&dir))?;
        let lock = sys::join(&[&dir, "lock"]);
        let held = sys::try_lock_file(&lock).map_err(|e| sys::go_path_error("open", &lock, &e))?;
        Ok(Keys { dir, _lock: held.ok_or("another limbo is using the key's folder. Try again")? })
    }

    fn path(&self, name: &str) -> String {
        sys::join(&[&self.dir, name])
    }

    /// Makes the pair: the public key.
    fn make(&self) -> Result<String, String> {
        let key = self.path("key");
        let args = ["-q", "-t", "ed25519", "-N", "", "-C", "", "-f", &key].map(String::from);
        let (said, r) = goexec::combined_output("ssh-keygen", &args);
        r.map_err(|e| format!("ssh-keygen: {e} {}", clean(&said, 200)))?;
        let public = self.path("key.pub");
        std::fs::read_to_string(&public).map(|k| k.trim_end().into()).map_err(|e| sys::go_path_error("open", &public, &e))
    }

    /// Only this guest is believed to be this guest.
    fn pin(&self, at: &At) -> Result<(), String> {
        let path = self.path("known_hosts");
        std::fs::write(&path, format!("limbo-{} {}\n", at.guest, at.host_key)).map_err(|e| sys::go_path_error("write", &path, &e))
    }

    /// ssh's arguments up to the command. Nothing of the person's own ssh settings has a part in it.
    pub(super) fn ssh(&self, at: &At) -> Vec<String> {
        let mut a = vec!["-F".into(), "/dev/null".into(), "-i".into(), self.path("key")];
        for o in [
            "BatchMode=yes",
            "IdentitiesOnly=yes",
            "PreferredAuthentications=publickey",
            "StrictHostKeyChecking=yes",
            &format!("UserKnownHostsFile={}", self.path("known_hosts")),
            "GlobalKnownHostsFile=/dev/null",
            &format!("HostKeyAlias=limbo-{}", at.guest),
            "CheckHostIP=no",
            "ConnectTimeout=10",
            // (a guest that is cut off does not answer, and its window stays to be looked at)
            "TCPKeepAlive=no",
            "LogLevel=ERROR",
        ] {
            a.extend(["-o".into(), o.into()]);
        }
        a.push(format!("{}@{}", viewer::USER, at.address));
        a
    }
}

impl Drop for Keys {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Waits until the guest's ssh greets.
fn answers(at: &At, news: &Receiver<News>) -> Result<(), String> {
    let by = Instant::now() + ANSWERS;
    let try_for = Duration::from_millis(250);
    while Instant::now() < by {
        if let Ok(mut s) = TcpStream::connect_timeout(&SocketAddr::from((at.address, 22)), try_for) {
            let mut hello = [0u8; 4];
            if s.set_read_timeout(Some(Duration::from_secs(5))).is_ok() && s.read_exact(&mut hello).is_ok() && &hello == b"SSH-" {
                return Ok(());
            }
        }
        match news.recv_timeout(Duration::from_millis(50)) {
            Ok(News::Stop) => return Err(STOPPED.into()),
            Ok(News::Gone) => return Err(GONE.into()),
            Ok(News::Held(_)) => return Err(HELD_BEFORE.into()),
            _ => {}
        }
    }
    Err(format!("the guest didn't respond within {} seconds. {}", ANSWERS.as_secs(), viewer::SILENT))
}

const GONE: &str = "Limbo ended the guest. To see why: sudo limbo report --plain";

/// The signals are blocked here, for the thread that takes them; a program that is started gets them.
fn own_signals(c: &mut Command) {
    // SAFETY: only system calls between fork and exec
    unsafe {
        c.pre_exec(|| {
            let mut none: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut none);
            match libc::pthread_sigmask(libc::SIG_SETMASK, &none, std::ptr::null_mut()) {
                0 => Ok(()),
                e => Err(std::io::Error::from_raw_os_error(e)),
            }
        });
    }
}

/// A program for the guest that ends with this process, however that ends, and so does all that it started.
pub(super) struct Window {
    child: Child,
    /// In the program's group: it kills the group when this process is gone and with it the other end of its input.
    guard: Child,
    said: Option<std::thread::JoinHandle<String>>,
}

impl Window {
    pub(super) fn start(mut c: Command) -> Result<Window, String> {
        let name = c.get_program().to_string_lossy().to_string();
        own_signals(&mut c);
        let mut child = c.process_group(0).spawn().map_err(|e| format!("{name}: {}", sys::go_err(&e)))?;
        let mut guard = Command::new("sh");
        // (notify-send takes its notification back on an interrupt)
        guard.args(["-c", "trap '' INT; read -r _; kill -INT 0; sleep 0.3; kill -KILL 0"]).process_group(child.id() as i32);
        guard.stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null());
        own_signals(&mut guard);
        let guard = guard.spawn().map_err(|e| {
            let _ = child.kill().and_then(|()| child.wait());
            format!("sh: {}", sys::go_err(&e))
        })?;
        let said = child.stderr.take().map(|mut e| {
            std::thread::spawn(move || {
                let mut b = vec![];
                let _ = (&mut e).take(8 << 10).read_to_end(&mut b);
                let _ = std::io::copy(&mut e, &mut std::io::sink());
                clean(String::from_utf8_lossy(&b).trim_end().replace('\r', "").replace('\n', "; ").as_bytes(), 500)
            })
        });
        Ok(Window { child, guard, said })
    }

    /// What it is told, for whoever asks first.
    pub(super) fn input(&mut self) -> Option<ChildStdin> {
        self.child.stdin.take()
    }

    /// What it prints, for whoever asks first.
    pub(super) fn output(&mut self) -> Option<ChildStdout> {
        self.child.stdout.take()
    }

    /// What it printed as its error, once it has ended.
    pub(super) fn said(&mut self) -> String {
        Some(self.errors()).filter(|s| !s.is_empty()).unwrap_or_else(|| "it gave no reason".into())
    }

    /// The same, empty when there was none.
    pub(super) fn errors(&mut self) -> String {
        self.said.take().and_then(|t| t.join().ok()).unwrap_or_default()
    }

    /// Ends it, unless it has ended: what it printed as its error.
    pub(super) fn stop(mut self) -> String {
        let said = self.said.take();
        drop(self);
        said.and_then(|t| t.join().ok()).unwrap_or_default()
    }

    /// How it ends, when it does within that time.
    pub(super) fn ends(&mut self, within: Duration) -> Option<ExitStatus> {
        let by = Instant::now() + within;
        loop {
            match self.child.try_wait() {
                Ok(None) if Instant::now() < by => std::thread::sleep(Duration::from_millis(10)),
                r => return r.ok().flatten(),
            }
        }
    }

    /// Until it ends (how), or this is told to stop, by a signal or by `tell` (None). `shows`: it is a window's, which has to be there within that time.
    pub(super) fn wait(
        &mut self,
        news: &Receiver<News>,
        shows: Option<Duration>,
        tell: &mut dyn FnMut(News) -> bool,
    ) -> Result<Option<ExitStatus>, String> {
        let mut by = shows.map(|s| Instant::now() + s);
        loop {
            if let Some(end) = self.child.try_wait().map_err(|e| sys::go_err(&e))? {
                return Ok(Some(end));
            }
            if by.is_some() && has_picture(self.child.id()) {
                by = None;
                tell(News::Shown);
            }
            if by.is_some_and(|by| Instant::now() > by) {
                return Err(format!("the app in the guest didn't show a window within {} seconds", shows.unwrap_or_default().as_secs()));
            }
            // (a window can be there for hours, all else is waited for)
            let nap = if shows.is_some() && by.is_none() { 250 } else { 25 };
            match news.recv_timeout(Duration::from_millis(nap)) {
                Ok(News::Stop) => return Ok(None),
                Ok(News::Gone) => return Err(GONE.into()),
                Ok(n) => {
                    if !tell(n) {
                        return Ok(None);
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => std::thread::sleep(Duration::from_millis(nap)),
            }
        }
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        let group = rustix::process::Pid::from_child(&self.child);
        let end = |s| {
            let _ = rustix::process::kill_process_group(group, s);
        };
        end(rustix::process::Signal::TERM);
        for _ in 0..40 {
            if !matches!(self.child.try_wait(), Ok(None)) {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        end(rustix::process::Signal::KILL);
        let _ = self.child.wait();
        let _ = self.guard.wait();
    }
}

/// Whether a program of this group holds the picture of a window: waypipe keeps one here for each that the guest's program draws.
fn has_picture(group: u32) -> bool {
    let its = |pid: &str| {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        // (its name in brackets may hold anything; behind it come the state, the parent and the group)
        stat.rsplit(')').next().and_then(|s| s.split_whitespace().nth(2)) == Some(&group.to_string())
    };
    let picture = |fd: std::io::Result<std::fs::DirEntry>| {
        let Ok(fd) = fd.map(|f| f.path()) else { return false };
        std::fs::read_link(&fd).is_ok_and(|l| l.to_string_lossy().starts_with("/memfd:"))
            && std::fs::metadata(&fd).is_ok_and(|m| m.len() > PICTURE)
    };
    let all = std::fs::read_dir("/proc").into_iter().flatten().flatten();
    all.map(|p| p.file_name().to_string_lossy().to_string())
        .filter(|p| p.bytes().all(|c| c.is_ascii_digit()) && its(p))
        .any(|p| std::fs::read_dir(format!("/proc/{p}/fd")).into_iter().flatten().any(picture))
}

/// The signals that would end this process; they are news instead, so that everything is taken away first.
pub(super) struct Signals(libc::sigset_t);

pub(super) fn signals() -> Signals {
    // SAFETY: plain calls on a local signal set
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for s in [libc::SIGINT, libc::SIGQUIT, libc::SIGTERM, libc::SIGHUP] {
            libc::sigaddset(&mut set, s);
        }
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        Signals(set)
    }
}

impl Signals {
    pub(super) fn pass_on(self, tell: Sender<News>) {
        std::thread::spawn(move || {
            let mut signal = 0;
            // SAFETY: waits for one of the set, which every thread of this process has blocked
            while unsafe { libc::sigwait(&self.0, &mut signal) } == 0 && tell.send(News::Stop).is_ok() {}
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEMZqDFMMdWwPSyRVkYFJzuUQhDJKeKyCGbKOHhyF6hB";

    #[test]
    fn a_strangers_file_name_is_only_a_name() {
        for (path, want) in [
            ("/home/a/Rechnung 12.pdf", "Rechnung 12.pdf"),
            ("--version", "version"),
            ("/tmp/.hidden", "hidden"),
            ("/tmp/..", "file"),
            ("a\u{1b}[2Jb\u{202e}fdp.exe", "a?[2Jb?fdp.exe"),
            ("$(reboot)'; x.txt", "$(reboot)'; x.txt"),
            ("Übersicht.docx", "Übersicht.docx"),
        ] {
            assert_eq!(plain_name(path), want, "{path}");
        }
        let long = plain_name(&format!("{}.pdf", "ä".repeat(120)));
        assert!(long.chars().count() == 76 && long.ends_with("ä.pdf") && long.contains('…'), "{long}");
        // and one word for a shell
        for name in ["a b", "it's", "$(id)", "`id`", "'; id; '", "a\\"] {
            let out = Command::new("sh").args(["-c", &format!("printf %s \"$HOME/\"{}", quoted(name))]).env("HOME", "/h").output().unwrap();
            assert_eq!(String::from_utf8(out.stdout).unwrap(), format!("/h/{name}"));
        }
    }

    #[test]
    fn only_a_file_is_opened() {
        let dir = std::env::temp_dir().join(format!("limbo-file-{}-{}", std::process::id(), sys::rand_hex(6)));
        std::fs::create_dir(&dir).unwrap();
        let path = |n: &str| dir.join(n).to_str().unwrap().to_string();
        std::fs::write(path("a"), "a").unwrap();
        assert!(whole_file(&path("a")).is_ok());
        assert!(whole_file(&path("none")).unwrap_err().contains("no such file"));
        // (a pipe that nobody writes to is not waited for)
        assert!(Command::new("mkfifo").arg(path("pipe")).status().unwrap().success());
        for no in [path("pipe"), path(""), "/dev/null".into()] {
            assert!(whole_file(&no).unwrap_err().ends_with("isn't a file"), "{no}");
        }
        File::create(path("big")).unwrap().set_len(LARGEST + 1).unwrap();
        assert!(whole_file(&path("big")).unwrap_err().contains("larger than 8 GiB"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_services_answers_are_read() {
        let line = |address: &str, key: &str| format!(r#"{{"guest":"r0123abcd","address":"{address}","user":"limbo","host_key":"{key}"}}"#);
        let want = At { guest: "r0123abcd".into(), address: Ipv4Addr::new(10, 213, 1, 2), host_key: KEY.into() };
        assert_eq!(at(&line("10.213.1.2", KEY)), Ok(want));
        for no in [line("-oProxyCommand=x", KEY), line("10.213.1.2", "x"), "{}".into(), String::new()] {
            assert!(at(&no).unwrap_err().contains("can't read the answer"), "{no}");
        }
        assert_eq!(refused(br#"{"code":"busy","error":"e","message":"4 are open","remedy":"close one"}"#), "4 are open. Close one");
        assert_eq!(refused(br#"{"code":"internal","error":"e"}"#), "e");
        assert_eq!(refused(b"404 page not found\n"), "Limbo's service said: 404 page not found?");
    }

    #[test]
    fn the_key_is_in_memory_only_and_goes() {
        for none in ["", "run", "/nowhere"] {
            assert!(Keys::new(none).is_err_and(|e| e.contains("no place in memory")), "{none}");
        }
        let dir =
            std::env::temp_dir().join(format!("limbo-keys-{}-{}", std::process::id(), sys::rand_hex(6))).to_str().unwrap().to_string();
        std::fs::create_dir(&dir).unwrap();
        let there = || sys::read_dir_sorted(&format!("{dir}/limbo-view")).unwrap().len();
        // what a killed one left goes with the next, the one that is in use stays
        std::fs::create_dir_all(format!("{dir}/limbo-view/0123")).unwrap();
        std::fs::write(format!("{dir}/limbo-view/0123/key"), "PRIVATE").unwrap();
        let one = Keys::new(&dir).unwrap();
        let two = Keys::new(&dir).unwrap();
        assert_eq!(there(), 2);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&one.dir).unwrap().permissions().mode() & 0o777, 0o700);
        drop((one, two));
        assert_eq!(there(), 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_window_is_seen_by_its_picture_and_ends_with_all_that_it_started() {
        let (tell, news) = mpsc::channel();
        // python has a memfd; the program in the group that holds it is not the first one
        let holds = |size: u64| {
            let py = format!("import os,time;f=os.memfd_create('w');os.ftruncate(f,{size});time.sleep(60)");
            let mut c = Command::new("sh");
            c.args(["-c", "python3 -c \"$0\" & echo $! >&2; wait", &py]).stderr(Stdio::piped());
            Window::start(c).unwrap()
        };
        let mut w = holds(PICTURE + 1);
        let mut seen = 0;
        let stop = tell.clone();
        let end = w.wait(&news, Some(SHOWS), &mut |n| {
            seen += u32::from(matches!(n, News::Shown));
            stop.send(News::Stop).unwrap();
            true
        });
        assert!(end.unwrap().is_none() && seen == 1);
        assert!(w.child.try_wait().unwrap().is_none());
        let left = |group: u32| {
            let its = |p: &std::fs::DirEntry| {
                let stat = std::fs::read_to_string(p.path().join("stat")).unwrap_or_default();
                let f: Vec<&str> = stat.rsplit(')').next().unwrap_or_default().split_whitespace().take(3).collect();
                f.get(2) == Some(&group.to_string().as_str()) && f[0] != "Z"
            };
            std::fs::read_dir("/proc").unwrap().flatten().filter(its).count()
        };
        let group = w.child.id();
        assert!(left(group) >= 3);
        drop(w);
        assert_eq!(left(group), 0);
        // this process is killed: the kernel closes the guard's input, and nothing else is done
        let mut w = holds(4096);
        drop(w.guard.stdin.take());
        let by = Instant::now() + Duration::from_secs(20);
        while left(w.child.id()) > 0 {
            assert!(Instant::now() < by);
            std::thread::sleep(Duration::from_millis(20));
        }
        drop(w);
        // no window: not waited for without end
        let mut w = holds(4096);
        assert!(w.wait(&news, Some(Duration::from_millis(600)), &mut |_| true).unwrap_err().contains("didn't show a window"));
        // the service's connection is closed
        tell.send(News::Gone).unwrap();
        assert_eq!(w.wait(&news, None, &mut |_| true).unwrap_err(), GONE);
        // whoever is told can end it, too
        tell.send(News::Held("restrict".into())).unwrap();
        assert!(w.wait(&news, None, &mut |n| !matches!(n, News::Held(_))).unwrap().is_none());
    }
}
