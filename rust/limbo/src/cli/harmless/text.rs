//! `limbo harmless --text`, the second half: a throwaway guest of its own reads the pictures that the copy has (crate::harmless::text).
//! It never gets the PDF, nor its name.

use super::{Heard, Timed, ENDS, HELD_READER, TAKES};
use crate::cli::view::{News, Window};
use crate::harmless::text::{self, Text, Word};
use crate::harmless::{Picture, Pictures};
use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

/// How many pages are read at once: as many as the guest has processors, and its memory is enough for four of the largest.
const AT_ONCE: usize = 4;
/// How long the guest may read a page, and how much longer its answer may take.
const READS: u64 = 60;
const LATER: Duration = Duration::from_secs(15);
/// A page whose answer has not begun by then has none.
const SILENT: Duration = Duration::from_secs(READS).saturating_add(LATER);
/// How ssh ends when it has no connection.
const NO_WAY: i32 = 255;

/// Why a page has no text.
#[derive(Debug)]
enum Miss {
    /// it alone: too large, too long, or tesseract could not
    Page,
    /// the guest sent nothing: it is gone, or this computer has too much else to do
    Silent(String),
    /// nothing more comes from this guest
    End(String),
    /// what it sends is not to be believed, before this either
    Wrong(String),
}

/// What was read.
pub(super) struct Reading {
    /// None: no page has any
    pub text: Option<Text>,
    /// so many pages could not be read
    pub without: usize,
    /// why there is no text, or not all
    pub why: String,
}

impl Reading {
    pub fn none(why: String, pages: usize) -> Reading {
        Reading { text: None, without: pages, why }
    }
}

/// Has the guest that `ssh` (the program and its arguments) reaches read all pages. `heard` says whether it was stopped or held meanwhile.
pub(super) fn read(ssh: &[String], copy: &File, all: &Pictures, news: &Receiver<News>, heard: &mut Heard) -> Reading {
    read_with(ssh, copy, all, news, heard, SILENT)
}

fn read_with(ssh: &[String], copy: &File, all: &Pictures, news: &Receiver<News>, heard: &mut Heard, pause: Duration) -> Reading {
    let pages = &all.pages;
    let (mut text, mut why) = (Text::new(pages.len()), String::new());
    let (mut read, mut wrong, mut silent) = (0, false, 0);
    let (next, stop, by) = (AtomicUsize::new(0), AtomicBool::new(false), Instant::now() + TAKES);
    std::thread::scope(|s| {
        // (a guest that answers faster than its words are taken in has to wait)
        let (tell, got) = mpsc::sync_channel(1);
        for _ in 0..AT_ONCE.min(pages.len()) {
            let (tell, next, stop) = (tell.clone(), &next, &stop);
            s.spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let n = next.fetch_add(1, Ordering::Relaxed);
                    let Some(p) = pages.get(n) else { return };
                    if tell.send((n, page(ssh, copy, p, (by, pause), stop))).is_err() {
                        return;
                    }
                }
            });
        }
        drop(tell);
        loop {
            match got.recv_timeout(Duration::from_millis(25)) {
                // (nothing of it is used)
                Ok(_) if heard.stopped || heard.dangerous => {}
                Ok((n, Ok(words))) => {
                    if text.add(n, &pages[n], &words) {
                        (read, silent) = (read + 1, 0);
                    } else {
                        why = "there's too much of it".into();
                        stop.store(true, Ordering::Relaxed);
                    }
                }
                Ok((_, Err(Miss::Page))) => {}
                Ok((_, Err(miss))) => {
                    wrong |= matches!(miss, Miss::Wrong(_));
                    silent += usize::from(matches!(miss, Miss::Silent(_)));
                    // (as many as are asked for at once, and none answered)
                    let goes_on = matches!(miss, Miss::Silent(_)) && silent < AT_ONCE.min(pages.len());
                    // (what ends the first one ends the others)
                    if let (Miss::Silent(w) | Miss::End(w) | Miss::Wrong(w), false) = (miss, goes_on || stop.swap(true, Ordering::Relaxed))
                    {
                        why = w;
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            heard.all(news);
            if heard.stopped || heard.dangerous || heard.gone {
                stop.store(true, Ordering::Relaxed);
            }
        }
    });
    if heard.dangerous || wrong {
        let why = if heard.dangerous { HELD_READER.into() } else { why };
        return Reading::none(why, pages.len());
    }
    let why = if why.is_empty() && heard.gone { "Limbo ended the guest that read it".into() } else { why };
    Reading { text: (!text.is_empty()).then_some(text), without: pages.len() - read, why }
}

fn page(ssh: &[String], copy: &File, p: &Picture, (by, silent): (Instant, Duration), stop: &AtomicBool) -> Result<Vec<Word>, Miss> {
    if p.pixels() > text::PIXELS {
        return Err(Miss::Page);
    }
    let px = p.read(copy).map_err(Miss::End)?;
    let mut c = Command::new(&ssh[0]);
    c.args(&ssh[1..]).arg(text::asked(READS)).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut c = Window::start(c).map_err(Miss::End)?;
    let (Some(mut to), Some(out)) = (c.input(), c.output()) else { return Err(Miss::End("ssh has no output".into())) };
    let from = Timed { out, by, silent, stop };
    let (table, end) = std::thread::scope(|s| {
        // (one that answers before it has read all of it is no reason to wait)
        let px = &px;
        s.spawn(move || {
            let _ = to.write_all(text::head(p).as_bytes()).and_then(|()| to.write_all(px));
        });
        let mut table = vec![];
        let read = from.take(text::TABLE as u64 + 1).read_to_end(&mut table);
        let end = if read.is_ok() && table.len() <= text::TABLE { c.ends(ENDS) } else { None };
        // (and with it, what is still written to it ends)
        let said = c.stop();
        (read.map(|_| table), end.map(|e| (e.code(), said)))
    });
    let table = table.map_err(|e| if e.kind() == ErrorKind::TimedOut { Miss::Silent(e.to_string()) } else { Miss::End(e.to_string()) })?;
    let wrong = || Miss::Wrong("the guest sent something other than a list of words".into());
    match end {
        Some((Some(0), _)) => text::words(&table, p, &px).ok_or_else(wrong),
        Some((Some(NO_WAY), said)) => {
            let said = if said.is_empty() { said } else { format!(": {said}") };
            Err(Miss::End(format!("the connection to the guest was lost{said}")))
        }
        // (tesseract failed, or timeout ended it)
        Some(_) => Err(Miss::Page),
        None => Err(wrong()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::harmless::copy;

    const HEAD: &str = "level\\tpage_num\\tblock_num\\tpar_num\\tline_num\\tword_num\\tleft\\ttop\\twidth\\theight\\tconf\\ttext\\n";

    /// What becomes of `pages` pages when the guest's program is this shell script; its input is the picture.
    fn with_guest(pages: usize, does: &str, heard: &mut Heard, tell: impl FnOnce(mpsc::Sender<News>)) -> Reading {
        waiting(SILENT, pages, does, heard, tell)
    }

    fn waiting(pause: Duration, pages: usize, does: &str, heard: &mut Heard, tell: impl FnOnce(mpsc::Sender<News>)) -> Reading {
        let path = std::env::temp_dir().join(format!("limbo-text-{}-{}", std::process::id(), crate::sys::rand_hex(6)));
        let from = [
            format!("pages {pages}\n").into_bytes(),
            [b"P6\n40 20\n255\n".to_vec(), [0, 0, 0, 255, 255, 0].repeat(400)].concat().repeat(pages),
        ];
        let mut file = File::options().read(true).write(true).create_new(true).open(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let all = copy(&mut &from.concat()[..], &mut file, &|_| Ok(()), &false.into()).unwrap();
        let (sender, news) = mpsc::channel();
        tell(sender);
        read_with(&["sh".into(), "-c".into(), does.into()], &file, &all, &news, heard, pause)
    }

    fn answers(word: &str) -> String {
        format!("cat >/dev/null; printf '{HEAD}5\\t1\\t1\\t1\\t1\\t1\\t2\\t2\\t30\\t10\\t96.5\\t{word}\\n'")
    }

    #[test]
    fn every_page_is_read() {
        let quiet = |_| {};
        let mut heard = Heard::default();
        // (more pages than are read at once; and it gets the picture, whole)
        let does = format!("[ $(wc -c) = 2413 ] || exit 1; {}", answers("word"));
        let r = with_guest(9, &does, &mut heard, quiet);
        assert!(r.text.is_some() && r.without == 0 && r.why.is_empty(), "{}", r.why);
        // nothing on them is no fault
        let r = with_guest(2, &format!("cat >/dev/null; printf '{HEAD}'"), &mut heard, quiet);
        assert!(r.text.is_none() && r.without == 0 && r.why.is_empty(), "{}", r.why);
        // tesseract fails, or takes too long: that page alone
        let r = with_guest(3, "exit 124", &mut heard, quiet);
        assert!(r.text.is_none() && r.without == 3 && r.why.is_empty(), "{}", r.why);
    }

    #[test]
    fn a_guest_that_is_no_good_ends_the_reading() {
        let quiet = |_| {};
        for (does, why) in [
            ("cat >/dev/null; echo lies", "other than a list of words"),
            ("exec sleep 60 >&-", "other than a list of words"),
            ("exec yes", "other than a list of words"),
            ("printf 'no route\\r\\n' >&2; exit 255", "connection to the guest was lost: no route"),
            ("exit 255", "connection to the guest was lost"),
        ] {
            let began = Instant::now();
            let r = with_guest(50, does, &mut Heard::default(), quiet);
            assert!(r.text.is_none() && r.without == 50 && r.why.ends_with(why), "{does}: {}", r.why);
            assert!(began.elapsed() < Duration::from_secs(40), "{does}");
        }
    }

    #[test]
    fn a_page_without_an_answer_is_one_page_and_four_are_the_end() {
        let once = std::env::temp_dir().join(format!("limbo-silent-{}-{}", std::process::id(), crate::sys::rand_hex(6)));
        let does = format!("mkdir {} 2>/dev/null && exec sleep 60; {}", once.display(), answers("word"));
        let r = waiting(Duration::from_secs(3), 9, &does, &mut Heard::default(), |_| {});
        std::fs::remove_dir(&once).unwrap();
        assert!(r.text.is_some() && r.without == 1 && r.why.is_empty(), "{} {}", r.without, r.why);
        let began = Instant::now();
        let r = waiting(Duration::from_secs(1), 90, "exec sleep 60", &mut Heard::default(), |_| {});
        assert!(r.text.is_none() && r.without == 90 && r.why == "the guest sent nothing for 1 seconds", "{}", r.why);
        assert!(began.elapsed() < Duration::from_secs(20));
    }

    #[test]
    fn answers_do_not_pile_up_and_are_not_worked_through_for_nothing() {
        let path =
            |what: &str| format!("{}/limbo-{what}-{}-{}", std::env::temp_dir().display(), std::process::id(), crate::sys::rand_hex(6));
        let (table, asked) = (path("table"), path("asked"));
        // (its words take long: each letter is of another font than the one before)
        let letters: Vec<char> = ('一'..='鿿').take(300).collect();
        let row = |w: String| format!("5\t1\t1\t1\t1\t1\t2\t2\t1\t1\t9\t{w}\n");
        let long: String = [letters[0], letters[299]].iter().collect::<String>().repeat(100);
        let rows = letters.iter().map(|c| row(c.to_string())).chain((0..2800).map(|_| row(long.clone()))).collect::<String>();
        std::fs::write(&table, HEAD.replace("\\t", "\t").replace("\\n", "\n") + &rows).unwrap();
        let mut heard = Heard::default();
        let r = with_guest(200, &format!("echo >> {asked}; cat >/dev/null; cat {table}"), &mut heard, |tell| {
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(1500));
                let _ = tell.send(News::Stop);
            });
        });
        let asked_for = std::fs::read(&asked).unwrap().len();
        [table, asked].iter().for_each(|f| std::fs::remove_file(f).unwrap());
        // one in work, one that waits, and one with each thread; and those that were there already are left
        let read = 200 - r.without;
        assert!(heard.stopped && read < 200 && (read + 1..=read + 2 + AT_ONCE).contains(&asked_for), "{asked_for} {read}");
    }

    #[test]
    fn it_stops_when_it_is_told_to_and_believes_nothing_of_a_held_guest() {
        for what in [News::Stop, News::Held("freeze".into()), News::Gone] {
            let mut heard = Heard::default();
            let began = Instant::now();
            let r = with_guest(9, "exec sleep 60", &mut heard, |tell| tell.send(what).unwrap());
            assert!(began.elapsed() < Duration::from_secs(20) && r.text.is_none() && r.without == 9);
            assert!(heard.stopped || r.why.contains("held as dangerous") || r.why.contains("Limbo ended the guest"), "{}", r.why);
        }
        let mut heard = Heard { dangerous: true, ..Default::default() };
        let r = with_guest(1, &answers("word"), &mut heard, |_| {});
        assert!(r.text.is_none() && r.without == 1);
    }
}
