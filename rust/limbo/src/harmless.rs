//! The harmless copy of a stranger's PDF (LIM-75), this side's half: from the pixels that a throwaway guest drew, a new PDF that has pictures
//! of the pages and nothing else. The guest's words are numbers, checked before anything is done with them, and then exactly as many bytes
//! as they ask for; no picture format, no font and no PDF of the guest's is ever read here. `limbo harmless` (cli/harmless.rs) has the guest.
//!
//! What comes: `pages N`, then each page as pdftoppm writes it: `P6`, `WIDTH HEIGHT`, `255`, and the three bytes of every pixel.

use crate::sys;
use miniz_oxide::deflate::core::{compress_to_output, create_comp_flags_from_zip_params, CompressorOxide, TDEFLFlush, TDEFLStatus};
use std::io::{BufRead, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};

/// How fine a page is drawn: small print can be read, and a page of text takes about 0.2 MiB.
pub const DPI: u32 = 150;
pub const PAGES: u32 = 2000;
/// The largest page (one of A0 has 35 million), and its longest side: a PDF's page ends at 200 inches.
pub const PIXELS: u64 = 64_000_000;
const SIDE: u32 = 200 * DPI;
/// The largest copy.
const LARGEST: u64 = 2 << 30;
/// A page that takes more than this is a scan or a photograph, most of it noise: its colours are rounded, which halves it.
const LOSSLESS: usize = 1 << 20;
const LEVEL: i32 = 6;

/// Writes the copy of what comes from the guest to `to`: how many pages it has. `room` is asked before each page, with what is about to be
/// written, and once `stop` is set it ends soon. After an error, `to` has a part of a copy that is of no use.
pub fn copy(
    from: &mut dyn BufRead,
    to: &mut dyn Write,
    room: &dyn Fn(u64) -> Result<(), String>,
    stop: &AtomicBool,
) -> Result<u32, String> {
    let count = match line(from, 20)?.strip_prefix(b"pages ").and_then(number) {
        None => return Err("the guest did not say how many pages the PDF has".into()),
        Some(0) => return Err("the PDF has no pages".into()),
        Some(n) if n > PAGES => return Err(format!("the PDF has {n} pages, and a copy can have {PAGES}")),
        Some(n) => n,
    };
    let mut pdf = Pdf::new(to)?;
    for n in 1..=count {
        let page = page(from, n, count, stop)?;
        let left = LARGEST.saturating_sub(pdf.at);
        if page.packed.len() as u64 > left {
            return Err(format!("the copy would be larger than {} GiB (page {n} of {count})", LARGEST >> 30));
        }
        room(page.packed.len() as u64)?;
        pdf.page(&page)?;
    }
    if !from.fill_buf().map_err(broke)?.is_empty() {
        return Err(format!("the guest sent more than the {count} pages that it named"));
    }
    pdf.end()?;
    Ok(count)
}

fn broke(e: std::io::Error) -> String {
    format!("the pages did not come: {}", sys::go_err(&e))
}

/// A line without its end; nothing when it is longer than `most` or has no end.
fn line(from: &mut dyn BufRead, most: u64) -> Result<Vec<u8>, String> {
    let mut l = vec![];
    from.take(most).read_until(b'\n', &mut l).map_err(broke)?;
    Ok(if l.pop() == Some(b'\n') { l } else { vec![] })
}

/// Digits alone, as a program writes a number.
fn number(s: &[u8]) -> Option<u32> {
    let plain = matches!(s, [b'0'] | [b'1'..=b'9', ..]) && s.len() <= 9 && s.iter().all(u8::is_ascii_digit);
    plain.then(|| s.iter().fold(0, |n, d| n * 10 + u32::from(d - b'0')))
}

struct Page {
    width: u32,
    height: u32,
    /// 3, or 1 when no pixel has a colour
    channels: usize,
    packed: Vec<u8>,
}

fn page(from: &mut dyn BufRead, n: u32, count: u32, stop: &AtomicBool) -> Result<Page, String> {
    if from.fill_buf().map_err(broke)?.is_empty() {
        return Err(format!("the guest drew only {} of the {count} pages", n - 1));
    }
    let wrong = || format!("what the guest sent as page {n} of {count} is no page");
    let kind = line(from, 3)?;
    let size = line(from, 20)?;
    let depth = line(from, 4)?;
    let mut sides = size.split(|c| *c == b' ').map(number);
    let (Some(Some(width)), Some(Some(height)), None) = (sides.next(), sides.next(), sides.next()) else { return Err(wrong()) };
    if kind != b"P6" || depth != b"255" || width == 0 || height == 0 {
        return Err(wrong());
    }
    let pixels = u64::from(width) * u64::from(height);
    if pixels > PIXELS || width.max(height) > SIDE {
        return Err(format!("page {n} of {count} is too large for a copy ({width} x {height} pixels)"));
    }
    // (memory is taken as the bytes come, not as they are announced)
    let mut rgb = vec![];
    from.take(pixels * 3).read_to_end(&mut rgb).map_err(broke)?;
    if rgb.len() as u64 != pixels * 3 {
        return Err(format!("page {n} of {count} was cut short"));
    }
    let (channels, packed) = pack(rgb, width as usize, stop).ok_or("stopped")?;
    Ok(Page { width, height, channels, packed })
}

/// None: it was stopped.
fn pack(mut px: Vec<u8>, width: usize, stop: &AtomicBool) -> Option<(usize, Vec<u8>)> {
    let grey = px.chunks_exact(3).all(|p| p[0] == p[1] && p[1] == p[2]);
    let channels = if grey { 1 } else { 3 };
    if grey {
        for i in 0..px.len() / 3 {
            px[i] = px[i * 3];
        }
        px.truncate(px.len() / 3);
    }
    let mut packed = deflate(&px, width * channels, stop)?;
    if packed.len() > LOSSLESS {
        drop(packed);
        px.iter_mut().for_each(|v| *v = rounded(*v));
        packed = deflate(&px, width * channels, stop)?;
    }
    Some((channels, packed))
}

/// One of 32 steps, black and white among them.
fn rounded(v: u8) -> u8 {
    let step = (u32::from(v) * 31 + 127) / 255;
    (step * 255 / 31) as u8
}

/// The rows as they are, or each as its difference to the one above, whichever is smaller; in front of each row the PNG number of that way.
fn deflate(px: &[u8], row: usize, stop: &AtomicBool) -> Option<Vec<u8>> {
    let packed = |up: bool| {
        // (row by row: a page can have 180 MiB)
        let mut z = CompressorOxide::new(create_comp_flags_from_zip_params(LEVEL, 15, 0));
        let (mut out, mut line) = (vec![], Vec::with_capacity(row + 1));
        for (y, now) in px.chunks_exact(row).enumerate() {
            if stop.load(Ordering::Relaxed) {
                return None;
            }
            line.clear();
            line.push(if up { 2 } else { 0 });
            if up && y > 0 {
                line.extend(now.iter().zip(&px[(y - 1) * row..]).map(|(a, b)| a.wrapping_sub(*b)));
            } else {
                line.extend_from_slice(now);
            }
            squeeze(&mut z, &line, TDEFLFlush::None, &mut out)?;
        }
        squeeze(&mut z, &[], TDEFLFlush::Finish, &mut out)?;
        Some(out)
    };
    std::thread::scope(|s| {
        let up = s.spawn(|| packed(true));
        let plain = packed(false)?;
        let up = up.join().ok()??;
        Some(if up.len() < plain.len() { up } else { plain })
    })
}

fn squeeze(z: &mut CompressorOxide, line: &[u8], flush: TDEFLFlush, out: &mut Vec<u8>) -> Option<()> {
    let (status, _) = compress_to_output(z, line, flush, |b| {
        out.extend_from_slice(b);
        true
    });
    matches!(status, TDEFLStatus::Okay | TDEFLStatus::Done).then_some(())
}

/// The new PDF, written from the front to the back. Object 1 is the catalog and 2 the list of pages; each page has the next three: itself,
/// what is drawn on it, and the picture.
struct Pdf<'a> {
    to: &'a mut dyn Write,
    at: u64,
    /// where each object begins, from the third on
    objects: Vec<u64>,
}

impl Pdf<'_> {
    fn new(to: &mut dyn Write) -> Result<Pdf<'_>, String> {
        let mut pdf = Pdf { to, at: 0, objects: vec![] };
        // (the second line says that the file is not text)
        pdf.put(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")?;
        Ok(pdf)
    }

    fn put(&mut self, b: &[u8]) -> Result<(), String> {
        self.at += b.len() as u64;
        self.to.write_all(b).map_err(|e| format!("the copy could not be written: {}", sys::go_err(&e)))
    }

    fn object(&mut self, body: &str) -> Result<usize, String> {
        self.objects.push(self.at);
        let n = self.objects.len() + 2;
        self.put(format!("{n} 0 obj\n{body}").as_bytes())?;
        Ok(n)
    }

    fn page(&mut self, p: &Page) -> Result<(), String> {
        let (w, h) = (points(p.width), points(p.height));
        let n = self.objects.len() + 3;
        self.object(&format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {w} {h}] /Resources << /XObject << /P {} 0 R >> >> /Contents {} 0 R >>\nendobj\n",
            n + 2,
            n + 1
        ))?;
        let draw = format!("q {w} 0 0 {h} 0 0 cm /P Do Q");
        self.object(&format!("<< /Length {} >>\nstream\n{draw}\nendstream\nendobj\n", draw.len()))?;
        let space = if p.channels == 1 { "DeviceGray" } else { "DeviceRGB" };
        self.object(&format!(
            "<< /Type /XObject /Subtype /Image /Width {} /Height {} /ColorSpace /{space} /BitsPerComponent 8 /Filter /FlateDecode \
             /DecodeParms << /Predictor 15 /Colors {} /BitsPerComponent 8 /Columns {} >> /Length {} >>\nstream\n",
            p.width,
            p.height,
            p.channels,
            p.width,
            p.packed.len()
        ))?;
        self.put(&p.packed)?;
        self.put(b"\nendstream\nendobj\n")
    }

    fn end(&mut self) -> Result<(), String> {
        let pages = self.objects.len() / 3;
        let catalog = self.at;
        self.put(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")?;
        let list = self.at;
        let kids: Vec<String> = (0..pages).map(|i| format!("{} 0 R", 3 + 3 * i)).collect();
        self.put(format!("2 0 obj\n<< /Type /Pages /Count {pages} /Kids [{}] >>\nendobj\n", kids.join(" ")).as_bytes())?;
        let table = self.at;
        let mut x = format!("xref\n0 {}\n0000000000 65535 f \n", self.objects.len() + 3);
        for at in [catalog, list].iter().chain(&self.objects) {
            x.push_str(&format!("{at:010} 00000 n \n"));
        }
        x.push_str(&format!("trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{table}\n%%EOF\n", self.objects.len() + 3));
        self.put(x.as_bytes())
    }
}

/// So many pixels in a PDF's unit, 1/72 inch.
fn points(pixels: u32) -> String {
    let hundredths = u64::from(pixels) * 7200 / u64::from(DPI);
    format!("{}.{:02}", hundredths / 100, hundredths % 100)
}

#[cfg(test)]
mod tests {
    use super::*;
    use miniz_oxide::inflate::decompress_to_vec_zlib;

    static GO: AtomicBool = AtomicBool::new(false);

    fn ppm(w: u32, h: u32, px: &[u8]) -> Vec<u8> {
        [format!("P6\n{w} {h}\n255\n").as_bytes(), px].concat()
    }

    fn try_it(from: &[u8]) -> Result<(u32, Vec<u8>), String> {
        let mut to = vec![];
        copy(&mut &from[..], &mut to, &|_| Ok(()), &GO).map(|n| (n, to))
    }

    /// The rows behind the numbers, as a PDF's reader gets them.
    fn unpack(packed: &[u8], row: usize) -> Vec<u8> {
        let mut px: Vec<u8> = vec![];
        for r in decompress_to_vec_zlib(packed).unwrap().chunks_exact(row + 1) {
            let above = px.len().checked_sub(row).map(|at| px[at..].to_vec()).unwrap_or(vec![0; row]);
            assert!(r[0] == 0 || r[0] == 2);
            px.extend(r[1..].iter().zip(above).map(|(v, a)| if r[0] == 2 { v.wrapping_add(a) } else { *v }));
        }
        px
    }

    #[test]
    fn the_copy_is_pictures_of_the_pages_and_nothing_else() {
        let red = [200u8, 10, 10].repeat(6);
        let (n, pdf) = try_it(&[b"pages 2\n".to_vec(), ppm(3, 2, &red), ppm(2, 1, &[7; 6])].concat()).unwrap();
        assert_eq!(n, 2);
        let text = String::from_utf8_lossy(&pdf);
        assert!(text.starts_with("%PDF-1.4\n") && text.ends_with("%%EOF\n"));
        for (what, times) in [("/Type /Page ", 2), ("/Subtype /Image", 2), ("/DeviceRGB", 1), ("/DeviceGray", 1), ("/Count 2", 1)] {
            assert_eq!(text.matches(what).count(), times, "{what}");
        }
        // every entry of the table is where its object begins
        let at = |s: &str| s.trim().parse::<usize>().unwrap();
        let table = at(text.rsplit("startxref\n").next().unwrap().lines().next().unwrap());
        let list = std::str::from_utf8(&pdf[table..]).unwrap();
        assert!(list.starts_with("xref\n0 9\n"));
        for (i, l) in list.lines().skip(3).take(8).enumerate() {
            assert!(l.len() == 19 && pdf[at(&l[..10])..].starts_with(format!("{} 0 obj\n", i + 1).as_bytes()), "{l}");
        }
    }

    #[test]
    fn a_page_keeps_its_pixels_and_a_noisy_one_nearly() {
        let mut seed = 1u32;
        let mut noise = || {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (seed >> 24) as u8
        };
        let small: Vec<u8> = (0..30 * 20 * 3).map(|_| noise()).collect();
        let (channels, packed) = pack(small.clone(), 30, &GO).unwrap();
        assert!(channels == 3 && unpack(&packed, 90) == small);
        // what goes down the page evenly is smaller as differences
        let even: Vec<u8> = (0..200u8).flat_map(|y| (0..300u32).map(move |x| (x * x % 251) as u8 ^ (y & 1))).collect();
        assert_eq!(unpack(&deflate(&even, 300, &GO).unwrap(), 300), even);
        let grey: Vec<u8> = (0..600).flat_map(|v| [(v % 256) as u8; 3]).collect();
        let (channels, packed) = pack(grey.clone(), 30, &GO).unwrap();
        assert!(channels == 1 && unpack(&packed, 30) == grey.iter().step_by(3).copied().collect::<Vec<_>>());

        let large: Vec<u8> = (0..1000 * 700 * 3).map(|_| noise()).collect();
        let (_, packed) = pack(large.clone(), 1000, &GO).unwrap();
        assert!(packed.len() < large.len() * 3 / 4);
        assert!(unpack(&packed, 3000).iter().zip(&large).all(|(a, b)| a.abs_diff(*b) <= 5));
        assert!([0, 255].iter().all(|v| rounded(*v) == *v));
    }

    #[test]
    fn whatever_else_the_guest_sends_makes_no_copy() {
        let page = ppm(2, 2, &[9; 12]);
        let with = |head: &str, rest: &[u8]| [head.as_bytes(), rest].concat();
        let bad = |size: &str| with(&format!("pages 1\nP6\n{size}\n255\n"), &[0; 64]);
        for (from, why) in [
            (vec![], "did not say how many pages"),
            (page.clone(), "did not say how many pages"),
            (with("pages -1\n", &page), "did not say how many pages"),
            (with("pages 01\n", &page), "did not say how many pages"),
            (with("pages 99999999999\n", &page), "did not say how many pages"),
            (with("pages 1", &[]), "did not say how many pages"),
            (b"pages 0\n".to_vec(), "has no pages"),
            (with("pages 2001\n", &page), "has 2001 pages"),
            (with("pages 3\n", &page), "drew only 1 of the 3 pages"),
            (with("pages 1\n", &page.repeat(2)), "more than the 1 pages"),
            (with("pages 1\n", &page[..page.len() - 1]), "page 1 of 1 was cut short"),
            (with("pages 1\n", b"P5\n2 2\n255\n0000"), "is no page"),
            (with("pages 1\n", b"P6\n2 2\n65535\n0000"), "is no page"),
            (with("pages 1\n", b"\x89PNG\r\n\x1a\n"), "is no page"),
            (bad("0 2"), "is no page"),
            (bad("2"), "is no page"),
            (bad("2 2 2"), "is no page"),
            (bad("2  2"), "is no page"),
            (bad("+2 2"), "is no page"),
            (bad("# 2 2"), "is no page"),
            (bad("999999999 999999999"), "too large for a copy"),
            (bad("30001 1"), "too large for a copy"),
            (bad("8001 8001"), "too large for a copy"),
        ] {
            let said = try_it(&from).unwrap_err();
            assert!(said.contains(why), "{:?}: {said}", String::from_utf8_lossy(&from));
        }
    }

    #[test]
    fn it_asks_for_room_before_each_page_and_can_be_stopped() {
        let from = [b"pages 2\n".to_vec(), ppm(2, 2, &[9; 12]).repeat(2)].concat();
        let (mut to, asked) = (vec![], std::cell::Cell::new(0));
        let room = |_| {
            asked.set(asked.get() + 1);
            if asked.get() == 2 {
                Err("the disk is full".to_string())
            } else {
                Ok(())
            }
        };
        assert_eq!(copy(&mut &from[..], &mut to, &room, &GO).unwrap_err(), "the disk is full");
        // and stops when it is told to
        assert_eq!(copy(&mut &from[..], &mut to, &|_| Ok(()), &AtomicBool::new(true)).unwrap_err(), "stopped");
    }
}
