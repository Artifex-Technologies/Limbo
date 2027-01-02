//! The guests of `limbo view` (LIM-73): one stranger's file, one throwaway guest from the prepared image ([`crate::viewer`]), gone with
//! its window. The person's own process hands the file over by ssh, with a key pair that it made for this one guest: the service never
//! sees the file, its name or its type. The guest lives as long as the connection on which it was asked for, however that ends: the
//! window closed, the program killed, a logout.

use crate::engine::{Ctx, Engine, EngineErr};
use crate::gojson::Obj;
use crate::manifest::{self, Manifest};
use crate::quarantine::{self, Holder};
use crate::viewer::{self, Viewer};
use crate::{detail, events, layer, runs, sys, virt, Refusal};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// How many at once: each has [`MEMORY_MB`] of the computer's memory for itself.
const MOST: usize = 4;
const MEMORY_MB: i64 = 2048;
/// That, and what QEMU needs for itself.
const TAKES_MB: i64 = MEMORY_MB + 256;
/// What stays free for everything else.
const SPARE_MB: i64 = 1024;
const DISK_GB: i64 = 20;
const STARTS: Duration = Duration::from_secs(60);
const TAKES_DOWN: Duration = Duration::from_secs(60);
/// How often a guest is taken down that does not go.
const TRIES: usize = 3;
/// The last line that whoever has the window gets, once the guest is taken down.
pub const GONE: &str = "{\"gone\":true}\n";
/// The file in a run's folder that says that the guest was one of these.
pub const MARK: &str = "view";

pub struct Views {
    engine: Arc<Engine>,
    holds: Arc<dyn Holder>,
    /// [`viewer::FILE`]
    file: String,
    /// the computer's free memory in MiB (the tests give their own)
    pub free_mb: fn() -> i64,
    /// before the next try to take a guest down
    pub pause: Duration,
    live: Mutex<Live>,
    /// the service ends, and every guest with it
    ends: AtomicBool,
}

#[derive(Default)]
struct Live {
    all: usize,
    /// of these, the ones that have not taken their memory yet
    starting: usize,
}

fn no(status: u16, code: &str, remedy: &str, message: &str) -> Refusal {
    Refusal::new(Some(status), code, remedy, message.into())
}

fn broke(e: impl std::fmt::Display) -> Refusal {
    no(500, "view_failed", "try again. To see what happened: sudo limbo report --plain", &e.to_string())
}

impl Views {
    pub fn new(engine: Arc<Engine>, holds: Arc<dyn Holder>, file: &str) -> Views {
        Views {
            engine,
            holds,
            file: file.into(),
            free_mb: || crate::sys::mem_available_mb().unwrap_or(0),
            pause: Duration::from_secs(5),
            live: Mutex::default(),
            ends: AtomicBool::new(false),
        }
    }

    fn live(&self) -> MutexGuard<'_, Live> {
        self.live.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Every guest is taken down, as far as that goes within `limit`, and no other starts.
    pub fn end(&self, limit: Duration) {
        self.ends.store(true, Ordering::SeqCst);
        let by = Instant::now() + limit;
        while self.live().all > 0 && Instant::now() < by {
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Starts a guest that `key` opens. It runs when this returns, and goes with what is returned.
    pub fn open(self: &Arc<Views>, key: &str, internet: bool, who: &str) -> Result<Open, Refusal> {
        if !manifest::host_key_ok(key) || key.split(' ').count() != 2 {
            return Err(no(
                400,
                "bad_request",
                "open the file with limbo view, which sends the right key",
                "that isn't a public ed25519 key",
            ));
        }
        let Some(viewer) = Viewer::load(&self.file).map_err(|e| {
            eprintln!("limbo serve: opening a file: {e}");
            let why = "couldn't read the settings of the image for opening files";
            no(500, "viewer_unread", "run sudo limbo viewer remove, then limbo viewer setup", why)
        })?
        else {
            return Err(no(409, "no_viewer", "run limbo viewer setup", "the image for opening files isn't set up yet"));
        };
        {
            let mut live = self.live();
            if self.ends.load(Ordering::SeqCst) {
                return Err(no(503, "ends", "try again in a moment", "Limbo's service is shutting down"));
            }
            if live.all >= MOST {
                return Err(no(
                    503,
                    "busy",
                    "close one of their windows first",
                    &format!("{MOST} files are already open in guests of their own"),
                ));
            }
            let free = (self.free_mb)();
            // (what those that start now will take is still counted as free)
            let free = free - live.starting as i64 * TAKES_MB;
            if free < TAKES_MB + SPARE_MB {
                let why = format!(
                    "there isn't enough free memory: the guest needs {TAKES_MB} MiB, {} MiB are free, and {SPARE_MB} MiB \
                    have to stay free",
                    free.max(0)
                );
                return Err(no(503, "no_memory", "close something that uses a lot of memory", &why));
            }
            live.all += 1;
            live.starting += 1;
        }
        // named as a run, with a run's folder: what a crash of this process leaves goes when it starts next (Manager::reap_orphans)
        let id = format!("r{}", sys::rand_hex(4));
        let work = sys::join(&[&self.engine.state_dir, "runs", &id]);
        let network = if internet { manifest::NET_INTERNET_ONLY } else { manifest::NET_NONE };
        let m = Manifest {
            name: id,
            os: manifest::OS_LINUX.into(),
            image: viewer.image,
            cpus: 4.min(crate::instances::host_limits().0),
            memory_mb: MEMORY_MB,
            disk_gb: DISK_GB,
            network: manifest::Network { mode: network.into(), allow: None },
            clipboard: manifest::CLIP_OFF.into(),
            disposable: true,
            one_time_key: true,
            access: manifest::Access { user: viewer::USER.into(), sudo: false },
            app: manifest::App { name: "view".into(), exec: viewer::OPEN.into() },
            provision: manifest::Provision { seed_iso: sys::join(&[&work, "seed.iso"]), ssh_public_key: key.into(), ..Default::default() },
            // (its kernel starts only with a graphics adapter: crate::distros)
            display: true,
            ..Default::default()
        };
        // from here on the guest is taken down whatever happens
        let mut open = Open { views: self.clone(), m, work, line: String::new(), starting: true, told: String::new(), over: false };
        let said = detail([("network", network), ("by", who)]);
        self.engine.events.emit(events::VIEW_OPEN, &open.m.name, said).map_err(|e| broke(sys::go_err(&e)))?;
        let started = open.start();
        open.has_started();
        started.map(|()| open)
    }
}

/// An open file's guest.
pub struct Open {
    views: Arc<Views>,
    m: Manifest,
    work: String,
    /// What whoever asked is told: a line of JSON.
    pub line: String,
    starting: bool,
    /// the level that was told, as far as it is held
    told: String,
    /// it was taken down, or that was tried
    over: bool,
}

impl Open {
    fn start(&mut self) -> Result<(), Refusal> {
        let (views, ctx) = (self.views.clone(), Ctx::background().with_timeout(STARTS));
        let e = &views.engine;
        for d in [&sys::dir(&self.work), &self.work] {
            runs::mkdir_traversable(d).map_err(|e| broke(sys::go_path_error("mkdir", d, &e)))?;
        }
        let mark = sys::join(&[&self.work, MARK]);
        std::fs::write(&mark, "").map_err(|e| broke(sys::go_path_error("open", &mark, &e)))?;
        let (host_key, host_public) = viewer::key_pair(e, &ctx, &sys::join(&[&self.work, "host_key"])).map_err(broke)?;
        let files = [("authorized_keys", self.m.provision.ssh_public_key.as_str()), ("host_key", &host_key)];
        runs::pack_cd(e, &ctx, &files, &sys::join(&[&self.work, "seed"]), &self.m.provision.seed_iso).map_err(broke)?;
        e.up(&ctx, &mut self.m).map_err(broke)?;
        let address = virt::ip4(virt::addr(&self.m).guest);
        let o = Obj::new().str("guest", &self.m.name).str("address", &address).str("user", viewer::USER);
        self.line = o.str("host_key", &host_public).str("open", viewer::OPEN).end() + "\n";
        Ok(())
    }

    fn has_started(&mut self) {
        if std::mem::take(&mut self.starting) {
            self.views.live().starting -= 1;
        }
    }

    /// Something new to tell whoever has the window (nothing: empty). None: the guest is gone.
    pub fn look(&mut self) -> Option<String> {
        if self.views.ends.load(Ordering::SeqCst) || !layer::is_open(&self.views.engine.kernel, &self.m.name) {
            return None;
        }
        // (a verdict cuts the guest off, and its record keeps the level that it was held at; nothing: it is free again)
        let level = match self.views.holds.holding(&self.m.name) {
            Some(hold) if hold.status == quarantine::STATUS_DANGEROUS => quarantine::LEVEL_ISOLATE.into(),
            Some(hold) => hold.level,
            None => String::new(),
        };
        if level == self.told {
            return Some(String::new());
        }
        self.told = level;
        Some(Obj::new().str("held", &self.told).end() + "\n")
    }
}

impl Open {
    /// Takes the guest down: what whoever has the window is told of it (nothing: it did not go).
    pub fn close(mut self) -> String {
        if self.goes() { GONE } else { "" }.into()
    }

    fn goes(&mut self) -> bool {
        self.over = true;
        self.has_started();
        let e = &self.views.engine;
        let mut down = Ok(());
        for again in 0..TRIES {
            if again > 0 {
                std::thread::sleep(self.views.pause);
            }
            down = e.down_regardless(&Ctx::background().with_timeout(TAKES_DOWN), &self.m);
            if down.is_ok() {
                break;
            }
        }
        // (else its folder stays, for the service's next start)
        if down.is_ok() {
            let _ = std::fs::remove_dir_all(&self.work);
        }
        let _ = e.events.emit(events::VIEW_CLOSE, &self.m.name, closed(&down));
        self.views.live().all -= 1;
        down.is_ok()
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        if !self.over {
            self.goes();
        }
    }
}

/// What the log says of the end.
pub fn closed(down: &Result<(), EngineErr>) -> crate::Detail {
    match down {
        Ok(()) => detail([("result", "gone")]),
        Err(e) => detail([("result", "failed"), ("reason", &crate::wine::record::clean(e.to_string().as_bytes(), 300))]),
    }
}
