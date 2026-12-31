//! The sandbox's own Wayland socket (LIM-12): before a run, limbo asks the desktop's compositor, through
//! wp_security_context_v1, for a listening socket whose clients the compositor knows to be sandboxed (a compositor that
//! honours it, such as Yggdrasil's, then offers them no screen capture, window list, virtual input, layers over other
//! windows or the lock). That socket, not the compositor's own, is bound into the sandbox.
//!
//! The few messages are written out here (the Wayland wire format: native-endian words, the object and the size with the
//! opcode, strings with their length and a zero byte padded to four bytes, descriptors as SCM_RIGHTS) rather than taken
//! from a Wayland library, as limbo's other protocols are. When the compositor cannot be reached or offers no security
//! context, the caller binds its socket as before, so a run never fails for it.

use std::io::{IoSlice, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The engine name the compositor is told (reverse-DNS, as the protocol asks).
pub const ENGINE: &str = "io.github.artifex_technologies.limbo";
const MANAGER: &str = "wp_security_context_manager_v1";
/// How long the compositor has to answer each round trip.
pub const ANSWER_IN: Duration = Duration::from_secs(3);

// object ids this client uses (wl_display is 1)
const DISPLAY: u32 = 1;
const REGISTRY: u32 = 2;
const FIRST_SYNC: u32 = 3;
const MANAGER_ID: u32 = 4;
const CONTEXT: u32 = 5;
const LAST_SYNC: u32 = 6;

/// What asking the compositor came to.
#[derive(Debug)]
pub enum Outcome {
    /// The sandbox's own socket, open while this lives.
    Made(Context),
    /// The compositor answered but offers no security context: its own socket is bound, as before.
    NoManager,
    /// The compositor's socket could not be used for this (not a socket, refused, no answer, an error): its own socket is
    /// bound, as before. The reason, for the record.
    Unreachable(String),
}

/// A security-context socket: the path to bind into the sandbox. Dropping it closes the descriptor whose hang-up tells the
/// compositor to stop listening, and removes the socket and its folder.
#[derive(Debug)]
pub struct Context {
    pub socket: PathBuf,
    dir: PathBuf,
    _close: OwnedFd,
}

impl Drop for Context {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket);
        let _ = std::fs::remove_dir(&self.dir);
    }
}

/// The compositor, connected, and what it offers there.
fn greet(compositor: &Path) -> Result<(UnixStream, Events, Vec<(u32, String)>), String> {
    let mut c = UnixStream::connect(compositor).map_err(|e| format!("connect: {e}"))?;
    c.set_read_timeout(Some(ANSWER_IN)).and_then(|()| c.set_write_timeout(Some(ANSWER_IN))).map_err(|e| format!("socket: {e}"))?;
    let mut out = Vec::new();
    msg(&mut out, DISPLAY, 1, &[Arg::U(REGISTRY)]); // get_registry
    msg(&mut out, DISPLAY, 0, &[Arg::U(FIRST_SYNC)]); // sync
    c.write_all(&out).map_err(|e| format!("write: {e}"))?;
    let mut events = Events::default();
    let globals = events.until_done(&mut c, FIRST_SYNC)?;
    Ok((c, events, globals))
}

/// The names of the protocols that the compositor offers on this socket.
pub fn globals(socket: &Path) -> Result<Vec<String>, String> {
    greet(socket).map(|(.., globals)| globals.into_iter().map(|(_, name)| name).collect())
}

/// Asks the compositor at `compositor` for a security-context socket at `dir`/wayland-0 (`dir` is made, mode 0700, and
/// must not exist yet), with the profile's name as the app id and the run's id as the instance id.
pub fn make(compositor: &Path, dir: &Path, app_id: &str, instance_id: &str) -> Outcome {
    let (mut c, mut events, globals) = match greet(compositor) {
        Ok(x) => x,
        Err(e) => return Outcome::Unreachable(e),
    };
    let Some((name, _)) = globals.iter().find(|(_, iface)| iface == MANAGER) else { return Outcome::NoManager };

    if let Err(e) = make_dir(dir) {
        return Outcome::Unreachable(format!("folder: {e}"));
    }
    let socket = dir.join("wayland-0");
    let listener = match UnixListener::bind(&socket) {
        Ok(l) => l,
        Err(e) => {
            let _ = std::fs::remove_dir(dir);
            return Outcome::Unreachable(format!("listen: {e}"));
        }
    };
    let (close_read, close_write) = match UnixStream::pair() {
        Ok(p) => p,
        Err(e) => {
            let _ = std::fs::remove_file(&socket);
            let _ = std::fs::remove_dir(dir);
            return Outcome::Unreachable(format!("close fd: {e}"));
        }
    };
    let context = Context { socket, dir: dir.to_path_buf(), _close: close_write.into() };

    let mut out = Vec::new();
    msg(&mut out, REGISTRY, 0, &[Arg::U(*name), Arg::S(MANAGER), Arg::U(1), Arg::U(MANAGER_ID)]); // bind
    msg(&mut out, MANAGER_ID, 1, &[Arg::U(CONTEXT)]); // create_listener(id, listen_fd, close_fd)
    if let Err(e) = send_with_fds(&c, &out, &[listener.as_fd(), close_read.as_fd()]) {
        return Outcome::Unreachable(format!("write: {e}"));
    }
    // the compositor holds its own copies now
    drop(listener);
    drop(close_read);
    let mut out = Vec::new();
    msg(&mut out, CONTEXT, 1, &[Arg::S(ENGINE)]);
    msg(&mut out, CONTEXT, 2, &[Arg::S(app_id)]);
    msg(&mut out, CONTEXT, 3, &[Arg::S(instance_id)]);
    msg(&mut out, CONTEXT, 4, &[]); // commit
    msg(&mut out, DISPLAY, 0, &[Arg::U(LAST_SYNC)]); // sync: an error would come before its answer
    if let Err(e) = c.write_all(&out) {
        return Outcome::Unreachable(format!("write: {e}"));
    }
    match events.until_done(&mut c, LAST_SYNC) {
        // the listener stays when this connection ends (the protocol says so)
        Ok(_) => Outcome::Made(context),
        Err(e) => Outcome::Unreachable(e),
    }
}

/// A socket's stand-in for tests that look only at its path.
#[cfg(test)]
pub fn testing_context(path: &str) -> Context {
    let socket = PathBuf::from(path);
    Context { dir: socket.parent().unwrap().to_path_buf(), socket, _close: UnixStream::pair().unwrap().0.into() }
}

fn make_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    if let Some(parent) = dir.parent() {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(parent)?;
    }
    std::fs::DirBuilder::new().mode(0o700).create(dir)
}

enum Arg<'a> {
    U(u32),
    S(&'a str),
}

/// One request: the object, the size and opcode, then the arguments.
fn msg(out: &mut Vec<u8>, object: u32, opcode: u16, args: &[Arg]) {
    let mut body = Vec::new();
    for a in args {
        match a {
            Arg::U(v) => body.extend_from_slice(&v.to_ne_bytes()),
            Arg::S(s) => {
                body.extend_from_slice(&(s.len() as u32 + 1).to_ne_bytes());
                body.extend_from_slice(s.as_bytes());
                body.push(0);
                while body.len() % 4 != 0 {
                    body.push(0);
                }
            }
        }
    }
    let size = (8 + body.len()) as u32;
    out.extend_from_slice(&object.to_ne_bytes());
    out.extend_from_slice(&((size << 16) | opcode as u32).to_ne_bytes());
    out.extend_from_slice(&body);
}

fn send_with_fds(c: &UnixStream, bytes: &[u8], fds: &[std::os::fd::BorrowedFd<'_>]) -> std::io::Result<()> {
    use rustix::net::{sendmsg, SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !control.push(SendAncillaryMessage::ScmRights(fds)) {
        return Err(std::io::Error::other("the descriptors do not fit"));
    }
    let n = sendmsg(c, &[IoSlice::new(bytes)], &mut control, SendFlags::NOSIGNAL)?;
    if n != bytes.len() {
        // the descriptors went with the first part; the rest is plain bytes
        let mut c = c;
        c.write_all(&bytes[n..])?;
    }
    Ok(())
}

/// The compositor's events as they arrive: the globals it announces, until a callback is done; an error event ends it.
#[derive(Default)]
struct Events {
    buf: Vec<u8>,
    globals: Vec<(u32, String)>,
}

impl Events {
    fn until_done(&mut self, c: &mut UnixStream, callback: u32) -> Result<Vec<(u32, String)>, String> {
        loop {
            while self.buf.len() >= 8 {
                let object = word(&self.buf, 0);
                let w = word(&self.buf, 4);
                let (size, opcode) = ((w >> 16) as usize, (w & 0xffff) as u16);
                if size < 8 || size % 4 != 0 {
                    return Err(format!("a message of {size} bytes"));
                }
                if self.buf.len() < size {
                    break;
                }
                let body: Vec<u8> = self.buf[8..size].to_vec();
                self.buf.drain(..size);
                match (object, opcode) {
                    (DISPLAY, 0) => {
                        let text = string(&body, 8).map(|(s, _)| s).unwrap_or_default();
                        return Err(format!("the compositor's error: {text}"));
                    }
                    (REGISTRY, 0) => {
                        if let Some((iface, _)) = string(&body, 4) {
                            self.globals.push((word(&body, 0), iface));
                        }
                    }
                    (o, 0) if o == callback => return Ok(self.globals.clone()),
                    _ => {} // delete_id, global_remove, the other callback
                }
            }
            let mut chunk = [0u8; 4096];
            match c.read(&mut chunk) {
                Ok(0) => return Err("the compositor closed the connection".into()),
                Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
                Err(e) => return Err(format!("read: {e}")),
            }
        }
    }
}

fn word(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4).map(|w| u32::from_ne_bytes([w[0], w[1], w[2], w[3]])).unwrap_or(0)
}

/// A string argument at `at`: the text (without its zero byte) and where the next argument starts.
fn string(b: &[u8], at: usize) -> Option<(String, usize)> {
    let len = word(b, at) as usize;
    let text = b.get(at + 4..at + 4 + len.saturating_sub(1))?;
    Some((String::from_utf8_lossy(text).into_owned(), at + 4 + len.div_ceil(4) * 4))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::net::{recvmsg, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags};
    use std::io::IoSliceMut;

    fn temp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("limbo-wl-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// One event from the fake compositor.
    fn event(object: u32, opcode: u16, args: &[Arg]) -> Vec<u8> {
        let mut v = Vec::new();
        msg(&mut v, object, opcode, args);
        v
    }

    /// Everything the client sends until it has sent a sync with `callback`: the requests (object, opcode, body) and the
    /// descriptors that came with them.
    fn requests_until(s: &UnixStream, buf: &mut Vec<u8>, callback: u32, fds: &mut Vec<OwnedFd>) -> Vec<(u32, u16, Vec<u8>)> {
        let mut seen = vec![];
        loop {
            while buf.len() >= 8 && buf.len() >= (word(buf, 4) >> 16) as usize {
                let size = (word(buf, 4) >> 16) as usize;
                let r = (word(buf, 0), (word(buf, 4) & 0xffff) as u16, buf[8..size].to_vec());
                buf.drain(..size);
                let done = r.0 == DISPLAY && r.1 == 0 && word(&r.2, 0) == callback;
                seen.push(r);
                if done {
                    return seen;
                }
            }
            let mut chunk = [0u8; 4096];
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
            let mut control = RecvAncillaryBuffer::new(&mut space);
            let got = recvmsg(s, &mut [IoSliceMut::new(&mut chunk)], &mut control, RecvFlags::CMSG_CLOEXEC).unwrap();
            for m in control.drain() {
                if let RecvAncillaryMessage::ScmRights(r) = m {
                    fds.extend(r);
                }
            }
            assert!(got.bytes > 0, "the client hung up early");
            buf.extend_from_slice(&chunk[..got.bytes]);
        }
    }

    /// A made-up compositor on `path` that announces `globals` and, when the manager is among them, takes one
    /// create_listener; it returns what it was sent.
    fn fake_compositor(
        path: &Path,
        globals: Vec<(u32, &'static str)>,
    ) -> std::thread::JoinHandle<(Vec<(u32, u16, Vec<u8>)>, Vec<OwnedFd>)> {
        let l = UnixListener::bind(path).unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let (mut buf, mut fds) = (vec![], vec![]);
            let mut seen = requests_until(&s, &mut buf, FIRST_SYNC, &mut fds);
            for (name, iface) in &globals {
                s.write_all(&event(REGISTRY, 0, &[Arg::U(*name), Arg::S(iface), Arg::U(1)])).unwrap();
            }
            s.write_all(&event(FIRST_SYNC, 0, &[Arg::U(0)])).unwrap();
            if globals.iter().any(|(_, i)| *i == MANAGER) {
                seen.extend(requests_until(&s, &mut buf, LAST_SYNC, &mut fds));
                s.write_all(&event(DISPLAY, 1, &[Arg::U(LAST_SYNC)])).unwrap();
                s.write_all(&event(LAST_SYNC, 0, &[Arg::U(0)])).unwrap();
            }
            (seen, fds)
        })
    }

    #[test]
    fn a_compositor_with_the_manager_gets_a_listening_socket_and_the_runs_names() {
        let d = temp("made");
        let comp = d.join("wayland-1");
        let server = fake_compositor(&comp, vec![(1, "wl_compositor"), (7, MANAGER), (9, "xdg_wm_base")]);
        let dir = d.join("limbo-wine/r1");
        let made = make(&comp, &dir, "games", "r1");
        let (seen, fds) = server.join().unwrap();
        let Outcome::Made(ctx) = made else { panic!("{made:?}") };
        assert_eq!(ctx.socket, dir.join("wayland-0"));
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};
        assert!(std::fs::metadata(&ctx.socket).unwrap().file_type().is_socket());
        assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);

        // what the compositor was sent, in order
        let ops: Vec<(u32, u16)> = seen.iter().map(|(o, op, _)| (*o, *op)).collect();
        assert_eq!(
            ops,
            [
                (DISPLAY, 1),
                (DISPLAY, 0),
                (REGISTRY, 0),
                (MANAGER_ID, 1),
                (CONTEXT, 1),
                (CONTEXT, 2),
                (CONTEXT, 3),
                (CONTEXT, 4),
                (DISPLAY, 0)
            ]
        );
        let bind = &seen[2].2;
        assert_eq!(word(bind, 0), 7, "the manager's global by its number");
        assert_eq!(string(bind, 4).unwrap().0, MANAGER);
        let s = |i: usize| string(&seen[i].2, 0).unwrap().0;
        assert_eq!((s(4), s(5), s(6)), (ENGINE.to_string(), "games".to_string(), "r1".to_string()));

        // the two descriptors: the listening socket at the path, and the other end of the pair whose hang-up ends it
        assert_eq!(fds.len(), 2);
        let listener = UnixListener::from(fds.into_iter().next().unwrap());
        listener.set_nonblocking(true).unwrap();
        let _client = UnixStream::connect(&ctx.socket).unwrap();
        assert!(listener.accept().is_ok(), "a sandboxed client reaches the compositor's copy of the socket");

        drop(ctx);
        assert!(!dir.exists(), "the socket and its folder go with the run");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn without_the_manager_or_a_compositor_the_old_socket_is_kept() {
        let d = temp("none");
        let comp = d.join("wayland-1");
        let server = fake_compositor(&comp, vec![(1, "wl_compositor"), (9, "xdg_wm_base")]);
        assert!(matches!(make(&comp, &d.join("limbo-wine/r2"), "p", "r2"), Outcome::NoManager));
        server.join().unwrap();
        assert!(!d.join("limbo-wine").exists(), "nothing made");

        // not a socket (the differential's made-up host has a plain file there), and nothing there
        std::fs::write(d.join("wayland-file"), "").unwrap();
        assert!(matches!(make(&d.join("wayland-file"), &d.join("x"), "p", "r"), Outcome::Unreachable(_)));
        assert!(matches!(make(&d.join("missing"), &d.join("x"), "p", "r"), Outcome::Unreachable(_)));
        assert!(!d.join("x").exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Against a real compositor (Yggdrasil's, headless): LIMBO_TEST_WAYLAND names its socket. A client through the
    /// sandbox's socket is offered what a window needs and no screen capture. `LIMBO_TEST_WAYLAND=... cargo test -- --ignored`
    #[test]
    #[ignore]
    fn a_real_compositor_hides_screen_capture_from_the_sandboxs_socket() {
        let comp = PathBuf::from(std::env::var("LIMBO_TEST_WAYLAND").expect("LIMBO_TEST_WAYLAND"));
        let d = temp("real");
        let made = make(&comp, &d.join("limbo-wine/r9"), "test", "r9");
        let Outcome::Made(ctx) = made else { panic!("{made:?}") };
        let list = |socket: &Path| {
            let mut c = UnixStream::connect(socket).unwrap();
            c.set_read_timeout(Some(ANSWER_IN)).unwrap();
            let mut out = Vec::new();
            msg(&mut out, DISPLAY, 1, &[Arg::U(REGISTRY)]);
            msg(&mut out, DISPLAY, 0, &[Arg::U(FIRST_SYNC)]);
            c.write_all(&out).unwrap();
            Events::default().until_done(&mut c, FIRST_SYNC).unwrap().into_iter().map(|(_, i)| i).collect::<Vec<_>>()
        };
        let (plain, sandboxed) = (list(&comp), list(&ctx.socket));
        assert!(plain.iter().any(|i| i == "zwlr_screencopy_manager_v1"), "{plain:?}");
        assert!(!sandboxed.iter().any(|i| i == "zwlr_screencopy_manager_v1" || i == MANAGER), "{sandboxed:?}");
        assert!(sandboxed.iter().any(|i| i == "wl_compositor") && sandboxed.iter().any(|i| i == "xdg_wm_base"), "{sandboxed:?}");
        drop(ctx);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_compositor_that_answers_with_an_error_is_not_used() {
        let d = temp("error");
        let comp = d.join("wayland-1");
        let l = UnixListener::bind(&comp).unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let (mut buf, mut fds) = (vec![], vec![]);
            requests_until(&s, &mut buf, FIRST_SYNC, &mut fds);
            s.write_all(&event(REGISTRY, 0, &[Arg::U(7), Arg::S(MANAGER), Arg::U(1)])).unwrap();
            s.write_all(&event(FIRST_SYNC, 0, &[Arg::U(0)])).unwrap();
            requests_until(&s, &mut buf, LAST_SYNC, &mut fds);
            s.write_all(&event(DISPLAY, 0, &[Arg::U(CONTEXT), Arg::U(2), Arg::S("invalid metadata")])).unwrap();
        });
        let got = make(&comp, &d.join("limbo-wine/r3"), "p", "r3");
        server.join().unwrap();
        match got {
            Outcome::Unreachable(e) => assert!(e.contains("invalid metadata"), "{e}"),
            other => panic!("{other:?}"),
        }
        assert!(!d.join("limbo-wine/r3").exists(), "the half-made socket is removed");
        std::fs::remove_dir_all(&d).unwrap();
    }
}
