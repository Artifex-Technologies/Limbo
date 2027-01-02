//! The disk layer of a throwaway guest that nobody can read afterwards (LIM-73, `one_time_key` in the manifest). What a guest writes
//! lies in a file beside its image, and a deleted file can still be read from the disk; after a power cut nothing has deleted it. So
//! the kernel encrypts it (dm-crypt) with a key made for this one start, which is in the kernel's memory only: once the guest is gone, or
//! the power, the file is noise. Libvirt knows a block device and no key: one that libvirt is given lies on the disk (its master key
//! beside the guest's state, and the disk's key, encrypted with that one, in the guest's log).

use crate::engine::{CmdErr, Ctx, Runner};
use crate::{machine, sys};
use std::os::unix::fs::OpenOptionsExt;

/// Where the kernel says which devices it has.
pub const KERNEL: &str = "/sys/block";
/// The names of Limbo's own (packaging/arch/limbo-layer.rules goes by it).
pub const PREFIX: &str = "limbo-layer-";
/// There while the computer goes to sleep with its memory on the disk, and until it is awake again (limbo-end-throwaway.service).
pub const SLEEPS: &str = "/run/limbo-sleeps";
/// It ends these guests at a shutdown, before libvirt can save them with their memory (packaging/arch/limbo-throwaway.service).
const AT_SHUTDOWN: &str = "limbo-throwaway.service";

pub fn device(guest: &str) -> String {
    format!("/dev/mapper/{PREFIX}{guest}")
}

/// The guests whose layer the kernel has open, and so its key. The kernel is asked: the names in /dev/mapper are udev's, which makes them
/// later, or not at all when it is stuck.
pub fn all(kernel: &str) -> Vec<String> {
    let devices = std::fs::read_dir(kernel).into_iter().flatten().flatten();
    let names = devices.filter_map(|d| std::fs::read_to_string(d.path().join("dm/name")).ok());
    names.filter_map(|n| n.trim_end().strip_prefix(PREFIX).map(String::from)).collect()
}

pub fn is_open(kernel: &str, guest: &str) -> bool {
    all(kernel).iter().any(|g| g == guest)
}

/// The file for a disk of `size` bytes: what a qcow2 file needs besides its content (a table entry of 8 bytes and a counter of 2
/// for each 64 KiB, its header, the first tables) has room in it. The file takes the space only once it is written.
fn room(size: u64) -> u64 {
    const MIB: u64 = 1 << 20;
    (size + size / 1024 + 64 * MIB).next_multiple_of(MIB)
}

/// 64 random bytes in hex, for cryptsetup's input: one line of text, which it hashes to the key.
fn key() -> std::io::Result<String> {
    let mut b = [0u8; 64];
    let mut got = 0;
    while got < b.len() {
        got += rustix::rand::getrandom(&mut b[got..], rustix::rand::GetRandomFlags::empty())?;
    }
    let k = sys::hex(&b);
    sys::wipe(&mut b);
    Ok(k)
}

/// Makes the file and the device over it for a disk of `size` bytes: the device's path.
pub fn open(runner: &dyn Runner, ctx: &Ctx, kernel: &str, file: &str, guest: &str, size: u64) -> Result<String, CmdErr> {
    if machine::exists(SLEEPS) {
        return Err(CmdErr::new(
            "your computer is about to hibernate, which writes its memory to the disk. Start the guest again after that. If the \
            hibernation was canceled, end it (sudo systemctl stop limbo-end-throwaway.service)"
                .into(),
        ));
    }
    close(runner, kernel, guest)?;
    runner.run(ctx, "", "systemctl", &["start".into(), AT_SHUTDOWN.into()])?;
    let make = || {
        let f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(file)?;
        f.set_len(room(size))
    };
    make().map_err(|e| CmdErr::new(sys::go_path_error("create", file, &e)))?;
    let key = key().map_err(|e| CmdErr::new(format!("couldn't make its key: {}", sys::go_err(&e))))?;
    let name = format!("{PREFIX}{guest}");
    let args = ["open", "--type", "plain", "--cipher", "aes-xts-plain64", "--key-size", "512", "--hash", "sha512"];
    let args: Vec<String> = args.iter().chain(&["--sector-size", "4096", file, &name]).map(|a| a.to_string()).collect();
    let r = runner.run(ctx, &key, "cryptsetup", &args);
    sys::wipe(&mut key.into_bytes());
    r.map(|()| device(guest))
}

fn remove(runner: &dyn Runner, how: &str, guest: &str) -> Result<(), CmdErr> {
    // (below what is left of the time that systemd gives `limbo end-throwaway`)
    let ctx = Ctx::background().with_timeout(std::time::Duration::from_secs(30));
    runner.run(&ctx, "", "dmsetup", &["remove".into(), how.into(), format!("{PREFIX}{guest}")])
}

/// The kernel takes the device away, and the key with it, as soon as the program that has it open now ends: QEMU, however that comes.
pub fn close_with_its_guest(runner: &dyn Runner, guest: &str) -> Result<(), CmdErr> {
    remove(runner, "--deferred", guest)
}

/// Takes the device away, and the key with it, also when the time for everything else is over. Without one there is nothing to do.
/// (`dmsetup` and not `cryptsetup close`: it also takes a device that a killed `cryptsetup open` left unfinished.)
pub fn close(runner: &dyn Runner, kernel: &str, guest: &str) -> Result<(), CmdErr> {
    if !is_open(kernel, guest) {
        return Ok(());
    }
    // (it can have gone by itself meanwhile)
    remove(runner, "--retry", guest).or_else(|e| if is_open(kernel, guest) { Err(e) } else { Ok(()) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_has_room_for_the_disk_and_its_tables() {
        for gib in [0u64, 1, 3, 40, 2048] {
            let size = gib << 30;
            // an entry of 8 bytes and a counter of 2 for each cluster of 64 KiB, both kept in whole clusters, and what points to them
            let tables = (size >> 16) * 10 + (size >> 29) * 16 + 16 * 65536;
            assert!(room(size) >= size + tables && room(size) % 4096 == 0, "{gib} GiB");
        }
    }

    #[test]
    fn no_key_is_like_another() {
        let (a, b) = (key().unwrap(), key().unwrap());
        assert!(a.len() == 128 && a != b && a.bytes().all(|c| c.is_ascii_hexdigit()));
    }
}
