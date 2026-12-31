//! The text of a harmless copy (LIM-80): a second throwaway guest reads the pictures that the copy has, and answers with tesseract's table
//! of words and places. This checks the table, and writes the words into the PDF as text that is not seen, over the picture of each.
//!
//! The words are the stranger's: whoever made the PDF chose what is on its pages, and a page that takes over tesseract answers what it
//! likes. What can be kept out is kept out here (links, letters that are not seen, words where nothing is); that the text says what the
//! picture shows can not be promised.

use super::{number, points, Picture, DPI};
use miniz_oxide::deflate::compress_to_vec_zlib;
use std::collections::HashMap;

/// The largest picture that is read: one of A2 has 9 million, and one of A1 took nearly two minutes.
pub const PIXELS: u64 = 16_000_000;
/// The longest table of a page. A page of A4 as full as it can be had 3300 words and 0.2 MiB.
pub const TABLE: usize = 4 << 20;
const LINES: usize = 50_000;
const LINE: usize = 1_000;
/// More than tesseract reads in the time that it has: a page of A2 full of small print had 11,000.
const WORDS: usize = 30_000;
const LETTERS: usize = 200;
/// The places of all words together can have so many times the page's pixels: they hardly lie over each other.
const COVERED: u64 = 4;
/// A word counts where its place has pixels that differ this much from the one in the middle, of 255: one in [`INK`] of them. Print in this
/// contrast is pale and can be seen; tesseract reads half of it. Words that are really there had at least one in 21.
const CONTRAST: u8 = 48;
const INK: u64 = 25;
/// What the text of all pages may take in the copy.
const PACKED: usize = 64 << 20;

/// The first line of tesseract's table. In front of each word's text are ten numbers and how sure tesseract is.
const HEAD: &[u8] = b"level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext";
const NUMBERS: usize = 10;
const OF_A_LINE: u32 = 4;
const OF_A_WORD: u32 = 5;

/// A place on the page, in pixels from its upper left corner.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Place {
    x: u32,
    y: u32,
    width: u32,
    height: u32,
}

impl Place {
    fn meets(&self, other: &Place) -> bool {
        let over = |a: u32, long: u32, b: u32, wide: u32| a < b + wide && b < a + long;
        over(self.x, self.width, other.x, other.width) && over(self.y, self.height, other.y, other.height)
    }
}

/// A word that may go into the copy, and where.
#[derive(Debug, PartialEq)]
pub struct Word {
    text: String,
    at: Place,
}

impl Word {
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Left, top, width and height.
    pub fn place(&self) -> (u32, u32, u32, u32) {
        (self.at.x, self.at.y, self.at.width, self.at.height)
    }
}

/// A line of the table whose form is right, and nothing more is known of its text.
struct Row<'a> {
    level: u32,
    at: Place,
    text: &'a [u8],
}

/// The words of a page, whose pixels are `px`, from the guest's table. Nothing: it is no such table.
pub fn words(table: &[u8], page: &Picture, px: &[u8]) -> Option<Vec<Word>> {
    let rows = rows(table)?;
    let (mut words, mut line) = (vec![], None);
    let (mut covered, mut raised) = (0, 0);
    let lines: Vec<Place> = rows.iter().filter(|r| r.level == OF_A_LINE).map(|r| r.at).collect();
    let mut next = 0usize;
    for r in &rows {
        let Place { x, y, width, height } = r.at;
        // (nine digits each: the sums fit)
        let within = width > 0 && height > 0 && x + width <= page.width && y + height <= page.height;
        if r.level == OF_A_LINE {
            // (crooked lines reach over each other, and their words would lie on those of the next)
            let beside = [next.checked_sub(1), Some(next + 1)].map(|i| i.and_then(|i| lines.get(i)));
            line = Some(r.at).filter(|l| within && !beside.into_iter().flatten().any(|b| b.meets(l)));
            next += 1;
        }
        if r.level != OF_A_WORD || !within {
            continue;
        }
        covered += u64::from(width) * u64::from(height);
        if covered > COVERED * page.pixels() {
            return None;
        }
        let Some(text) = letters(r.text) else { continue };
        if ink(&r.at, page, px) {
            // (as high as its line, so that a mark over the line is even)
            let l = line.filter(|l: &Place| l.y <= y && y + height <= l.y + l.height).unwrap_or(r.at);
            raised += u64::from(width) * u64::from(l.height);
            let l = if raised > COVERED * page.pixels() { r.at } else { l };
            words.push(Word { text, at: Place { y: l.y, height: l.height, ..r.at } });
        }
    }
    let alone = alone(&words, page);
    for (w, alone) in words.iter_mut().zip(alone) {
        w.text = unlinked(&w.text, alone);
    }
    words.retain(|w| !w.text.is_empty());
    Some(words)
}

/// For each word whether nothing else lies on its place or right beside it, and its letters are neither pressed together nor flat. Only those
/// are asked that have a mark which may stay then.
fn alone(words: &[Word], page: &Picture) -> Vec<bool> {
    let asks = |w: &Word| unlinked(&w.text, true) != unlinked(&w.text, false);
    if !words.iter().any(asks) {
        return vec![false; words.len()];
    }
    let row = page.width as usize;
    let mut times = vec![0u8; row * page.height as usize];
    let rows = |at: &Place, wider: u32| {
        let (from, to) = (at.x.saturating_sub(wider), (at.x + at.width + wider).min(page.width));
        (at.y..at.y + at.height).map(move |y| y as usize * row + from as usize..y as usize * row + to as usize)
    };
    for w in words {
        rows(&w.at, 0).for_each(|r| times[r].iter_mut().for_each(|n| *n = n.saturating_add(1)));
    }
    let its_own = |w: &Word| {
        let on = rows(&w.at, w.at.height / 7 + 1).map(|r| times[r].iter().map(|n| u64::from(*n)).sum::<u64>()).sum::<u64>();
        on == u64::from(w.at.width) * u64::from(w.at.height)
    };
    // (what Chrome takes for the same place is a seventh of a letter's width, also up and down)
    let even = |w: &Word| {
        let square = u64::from(w.at.height) * w.text.chars().count() as u64;
        (square / 10 + 1..=square).contains(&w.at.width.into())
    };
    words.iter().map(|w| asks(w) && even(w) && its_own(w)).collect()
}

/// The table's lines, each of twelve fields and the first ten numbers. All of it is looked at before any word is.
fn rows(table: &[u8]) -> Option<Vec<Row<'_>>> {
    if table.len() > TABLE {
        return None;
    }
    let mut lines = table.strip_suffix(b"\n")?.split(|c| *c == b'\n');
    if lines.next() != Some(HEAD) {
        return None;
    }
    let (mut rows, mut words) = (vec![], 0);
    for l in lines {
        let mut fields = l.split(|c| *c == b'\t');
        let mut n = [0; NUMBERS];
        for n in &mut n {
            *n = number(fields.next()?)?;
        }
        let (sure, text) = (fields.next()?, fields.next()?);
        let sure = sure.len() <= 12 && !sure.is_empty() && sure.iter().all(|c| c.is_ascii_digit() || b"-.".contains(c));
        words += usize::from(n[0] == OF_A_WORD);
        if !sure || fields.next().is_some() || l.len() > LINE || !(1..=OF_A_WORD).contains(&n[0]) || rows.len() == LINES || words > WORDS {
            return None;
        }
        rows.push(Row { level: n[0], at: Place { x: n[6], y: n[7], width: n[8], height: n[9] }, text });
    }
    Some(rows)
}

/// Letters, digits and signs that a page can show, of the scripts that the image can read (crate::viewer::SCRIPTS). None of them is
/// unseen, turns the direction or changes its neighbours. And none is another way to write a sign of an address, which a PDF reader would
/// see through; the dots of [`unlinked`] are the exception.
const SEEN: [(char, char); 31] = [
    ('!', '~'),
    // Latin
    ('¡', '¬'),
    ('®', 'ʯ'),
    ('Ḁ', 'ỿ'),
    // Greek, Cyrillic, Armenian, Hebrew
    ('\u{300}', '\u{304}'),
    ('\u{306}', '\u{307}'),
    ('\u{327}', '\u{327}'),
    ('Ͱ', '\u{52f}'),
    ('\u{531}', '\u{58f}'),
    ('\u{591}', '\u{5f4}'),
    ('ἀ', '῾'),
    // Arabic
    ('\u{606}', '\u{61b}'),
    ('\u{61d}', '\u{6dc}'),
    ('\u{6de}', '\u{6ff}'),
    // India, Thailand, Laos, Tibet, Burma, Georgia
    ('\u{900}', '\u{10ff}'),
    // Ethiopia
    ('\u{1200}', '\u{139f}'),
    // Khmer
    ('\u{1780}', '\u{17b3}'),
    ('\u{17b6}', '\u{17f9}'),
    // dashes, quotation marks, dots, per mille
    ('‐', '‧'),
    ('‰', '›'),
    ('₠', '₿'),
    ('№', '№'),
    ('™', '™'),
    ('−', '−'),
    // China, Japan, Korea
    ('①', '⑳'),
    ('、', '】'),
    ('〒', '〗'),
    ('ぁ', 'ゖ'),
    ('゛', 'ヿ'),
    ('一', '鿿'),
    ('가', '힣'),
];

/// Of these only the letters around them are kept: joiners, and the marks that tesseract sets for Hebrew and Arabic.
fn unseen(c: char) -> bool {
    matches!(c, '\u{ad}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
}

/// A word's text as it may be in the copy; None: the word is left out.
fn letters(text: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(text).ok()?;
    // (the wide forms of Chinese and Japanese print, as the letters that they are; a fraction's stroke; the letters of Hawaii and others that
    // look like an apostrophe)
    let plain = |c: char| match c {
        '！'..='～' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
        '\u{2044}' => '/',
        '\u{2bb}' | '\u{2bc}' => '\'',
        c => c,
    };
    let word: Vec<char> = text.chars().filter(|c| !unseen(*c)).map(plain).collect();
    let good = |c: &char| SEEN.iter().any(|(from, to)| (from..=to).contains(&c));
    (!word.is_empty() && word.len() <= LETTERS && word.iter().all(good)).then(|| word.iter().collect())
}

/// PDF readers make a link of what looks like an address, also in text that is not seen and across words (Chrome's and Firefox's do). Every
/// address has an `@`, or a colon or a dot behind a letter, so none of these gets in: there is a space instead. (One put in beside them
/// would not do. Firefox drops a space where letters are pressed together, and Chrome a letter where the same one lies already, which can be
/// a stranger's doing.) What stays is a dot or a colon between two digits, as in a date, a time or an amount, of a word that is `alone`.
fn unlinked(word: &str, alone: bool) -> String {
    let c: Vec<char> = word.chars().collect();
    let digit = |i: Option<usize>| i.and_then(|i| c.get(i)).is_some_and(char::is_ascii_digit);
    let stays = |i: usize| alone && digit(i.checked_sub(1)) && digit(Some(i + 1));
    let of = |(i, c): (usize, &char)| match c {
        '.' | ':' if stays(i) => *c,
        '.' | ':' | '@' | '․'..='…' => ' ',
        c => *c,
    };
    c.iter().enumerate().map(of).collect::<String>().trim().into()
}

/// The letters as they lie on the page, from left to right: those of a Hebrew or Arabic word the other way round, and in it numbers and
/// Latin letters as they are. That is how PDF readers expect them.
fn laid(word: &str) -> Vec<char> {
    let mut c: Vec<char> = word.chars().collect();
    let from_right = |c: &char| ('\u{590}'..='\u{8ff}').contains(c) && !matches!(c, '\u{660}'..='\u{66c}' | '\u{6f0}'..='\u{6f9}');
    if !c.iter().find(|c| c.is_alphabetic()).is_some_and(from_right) {
        return c;
    }
    c.reverse();
    for part in c.split_mut(from_right) {
        // (other signs at its ends belong to the word around it)
        let its = |c: &char| c.is_alphanumeric() || "%‰٪$€£₪".contains(*c);
        if let (Some(a), Some(b)) = (part.iter().position(its), part.iter().rposition(its)) {
            part[a..=b].reverse();
        }
    }
    c
}

/// Whether something that can be seen is at a word's place.
fn ink(at: &Place, page: &Picture, px: &[u8]) -> bool {
    // (with a little of what is around it: the place of a dash is all dash)
    let (left, top) = (at.x.saturating_sub(2), at.y.saturating_sub(2));
    let (right, bottom) = ((at.x + at.width + 2).min(page.width), (at.y + at.height + 2).min(page.height));
    let mut light = [0u64; 256];
    for y in top..bottom {
        let row = y as usize * page.width as usize;
        let Some(row) = px.get((row + left as usize) * page.channels..(row + right as usize) * page.channels) else { return false };
        for p in row.chunks_exact(page.channels) {
            let v = if let [r, g, b] = p { (u32::from(*r) * 3 + u32::from(*g) * 6 + u32::from(*b)) / 10 } else { p[0].into() };
            light[v as usize] += 1;
        }
    }
    let all: u64 = light.iter().sum();
    let mut below = 0;
    let middle = light.iter().position(|n| {
        below += n;
        below * 2 >= all
    });
    let far = |v: usize| v.abs_diff(middle.unwrap_or(0)) >= CONTRAST.into();
    let seen: u64 = light.iter().enumerate().filter(|(v, _)| far(*v)).map(|(_, n)| n).sum();
    seen * INK >= all
}

/// Codes of a font, which has 256. The first of each is the space.
const CODES: usize = 255;

/// The text of the copy, page by page as it comes.
pub struct Text {
    /// each letter has its number here: which font, and which code in it
    letters: Vec<char>,
    known: HashMap<char, usize>,
    /// what sets the words of each page
    pub(super) pages: Vec<Option<Vec<u8>>>,
    size: usize,
    words: usize,
}

impl Text {
    pub fn new(pages: usize) -> Text {
        Text { letters: vec![], known: HashMap::new(), pages: vec![None; pages], size: 0, words: 0 }
    }

    pub fn is_empty(&self) -> bool {
        self.words == 0
    }

    /// The words of page `n`, counted from 0. No: there is no more room for text.
    pub fn add(&mut self, n: usize, page: &Picture, words: &[Word]) -> bool {
        if words.is_empty() {
            return true;
        }
        // (3: neither filled nor drawn)
        let mut set = String::from("BT 3 Tr\n");
        for w in words {
            self.word(w, page, &mut set);
        }
        set.push_str("ET");
        let packed = compress_to_vec_zlib(set.as_bytes(), 6);
        self.size += packed.len();
        if self.size > PACKED {
            return false;
        }
        self.words += words.len();
        self.pages[n] = Some(packed);
        true
    }

    /// Every letter is half as wide as the word is high, and the whole is stretched or pressed over its place.
    fn word(&mut self, w: &Word, page: &Picture, set: &mut String) {
        let Place { x, y, width, height } = w.at;
        let stretch = 200.0 * f64::from(width) / (w.text.chars().count() as f64 * f64::from(height));
        // (the letters reach a fifth of their height below the line)
        let up = points(page.height - y - height + height / 5);
        set.push_str(&format!("{stretch:.2} Tz 1 0 0 1 {} {up} Tm\n", points(x)));
        let (mut font, size) = (None, points(height));
        let of = |c: char, all: &mut Text| match c {
            ' ' => None,
            c => {
                let n = *all.known.entry(c).or_insert(all.letters.len());
                if n == all.letters.len() {
                    all.letters.push(c);
                }
                Some(n)
            }
        };
        // (Chinese and Japanese have no spaces between their words)
        let space = !w.text.ends_with(|c| ('、'..='鿿').contains(&c));
        for c in laid(&w.text).into_iter().chain(space.then_some(' ')) {
            let n = of(c, self);
            // (the space is in every font; a word begins with a letter)
            let its = n.map(|n| n / CODES).or(font).unwrap_or(0);
            if font != Some(its) {
                set.push_str(&format!("{}/F{its} {size} Tf <", if font.is_some() { "> Tj " } else { "" }));
                font = Some(its);
            }
            set.push_str(&format!("{:02X}", n.map_or(0, |n| n % CODES + 1)));
        }
        set.push_str("> Tj\n");
    }

    /// For each font its number of letters, and the table by which a reader knows them.
    pub(super) fn fonts(&self) -> impl Iterator<Item = (usize, String)> + '_ {
        self.letters.chunks(CODES).map(|letters| {
            let mut map = String::from(
                "/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n\
                 /CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n/CMapName /Adobe-Identity-UCS def\n\
                 /CMapType 2 def\n1 begincodespacerange\n<00> <FF>\nendcodespacerange\n",
            );
            let codes: Vec<(usize, char)> = std::iter::once(' ').chain(letters.iter().copied()).enumerate().collect();
            // (a hundred at once is the most that the format allows)
            for part in codes.chunks(100) {
                map.push_str(&format!("{} beginbfchar\n", part.len()));
                for (code, c) in part {
                    let units: String = c.encode_utf16(&mut [0; 2]).iter().map(|u| format!("{u:04X}")).collect();
                    map.push_str(&format!("<{code:02X}> <{units}>\n"));
                }
                map.push_str("endbfchar\n");
            }
            map.push_str("endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend");
            (codes.len(), map)
        })
    }
}

/// The picture for tesseract, which knows this form by its first letters.
pub fn head(page: &Picture) -> String {
    format!("P{}\n{} {}\n255\n", if page.channels == 1 { 5 } else { 6 }, page.width, page.height)
}

/// The guest's program and what it is told.
pub fn asked(seconds: u64) -> String {
    format!("{} {DPI} {seconds}", crate::viewer::WORDS)
}

#[cfg(test)]
mod tests {
    use super::super::{copy, tests::picture};
    use super::*;
    use miniz_oxide::inflate::decompress_to_vec_zlib;

    const AT: &str = "10\t10\t60\t20";

    fn row(level: u32, at: &str, text: &str) -> String {
        format!("{level}\t1\t1\t1\t1\t1\t{at}\t{}\t{text}\n", if level == OF_A_WORD { "96.441963" } else { "-1" })
    }

    fn table(rows: &[String]) -> Vec<u8> {
        [HEAD, b"\n", rows.concat().as_bytes()].concat()
    }

    /// The table of a page of 200 x 100 pixels that has ink in every place.
    fn read(table: &[u8]) -> Option<Vec<Word>> {
        let px: Vec<u8> = (0..200 * 100).map(|i| if i % 4 == 0 { 0 } else { 255 }).collect();
        words(table, &picture(200, 100, 1), &px)
    }

    fn one(text: &str) -> Option<String> {
        read(&table(&[row(5, AT, text)])).unwrap().pop().map(|w| w.text)
    }

    #[test]
    fn words_are_taken_with_their_places() {
        let word = |text: &str, x, y, width, height| Word { text: text.into(), at: Place { x, y, width, height } };
        let page = [
            row(1, "0\t0\t200\t100", ""),
            row(4, "10\t10\t180\t30", ""),
            row(5, "10\t18\t60\t20", "one"),
            row(5, "80\t12\t60\t20", "Zwei"),
            // out of its line
            row(5, "150\t35\t40\t20", "три"),
            // out of the page, or nowhere
            row(5, "150\t10\t51\t20", "x"),
            row(5, "999999999\t10\t999999999\t20", "x"),
            row(5, "10\t10\t0\t20", "x"),
            // a line that is none is not asked
            row(4, "10\t70\t999\t30", ""),
            row(5, "0\t0\t200\t100", "all"),
            row(5, "10\t10\t20\t20", " "),
        ];
        let want = [word("one", 10, 10, 60, 30), word("Zwei", 80, 10, 60, 30), word("три", 150, 35, 40, 20), word("all", 0, 0, 200, 100)];
        assert_eq!(read(&table(&page)).unwrap(), want);
        assert_eq!(read(&table(&[])).unwrap(), []);
        // two crooked lines, one over the other: each word stays where it is, and keeps its dot
        let crooked = [
            row(4, "0\t0\t200\t40", ""),
            row(5, "0\t20\t60\t20", "1.2"),
            row(5, "140\t0\t60\t20", "3.4"),
            row(4, "0\t24\t200\t40", ""),
            row(5, "0\t44\t60\t20", "5.6"),
            row(5, "140\t24\t60\t20", "7.8"),
        ];
        let want = [word("1.2", 0, 20, 60, 20), word("3.4", 140, 0, 60, 20), word("5.6", 0, 44, 60, 20), word("7.8", 140, 24, 60, 20)];
        assert_eq!(read(&table(&crooked)).unwrap(), want);
    }

    #[test]
    fn what_is_no_such_table_is_not_taken_at_all() {
        let good = row(5, AT, "good");
        let with = |bad: &str| table(&[good.clone(), bad.into()]);
        assert_eq!(read(&with(&good)).unwrap().len(), 2);
        for bad in [
            "\n",
            "5\n",
            &row(5, "10\t10\t60", "x"),
            &row(5, "10\t10\t60\t20\t9", "x"),
            &row(5, "-1\t10\t60\t20", "x"),
            &row(5, "+1\t10\t60\t20", "x"),
            &row(5, "01\t10\t60\t20", "x"),
            &row(5, "\t10\t60\t20", "x"),
            &row(5, "9999999999\t10\t60\t20", "x"),
            &row(0, AT, "x"),
            &row(6, AT, "x"),
            &row(5, AT, "x").replace("96.441963", "nan"),
            &row(5, AT, "x").replace("96.441963", ""),
            &row(5, AT, "x").replace("96.441963", "0000000000000"),
            &row(5, AT, &"x".repeat(LINE)),
            good.trim_end(),
        ] {
            assert!(read(&with(bad)).is_none(), "{bad}");
        }
        for bad in [&b""[..], b"\n", b"level\n", good.as_bytes(), HEAD] {
            assert!(read(bad).is_none());
        }
        // too many lines, words, bytes, and places over each other
        let small = |n| vec![row(5, "10\t10\t9\t9", "a"); n];
        assert!(read(&table(&small(1000))).is_none() && read(&table(&small(900))).unwrap().len() == 900);
        assert!(rows(&table(&small(WORDS))).is_some() && rows(&table(&small(WORDS + 1))).is_none());
        let empty = |n| vec![row(3, "0\t0\t0\t0", ""); n];
        assert!(rows(&table(&empty(LINES))).is_some() && rows(&table(&empty(LINES + 1))).is_none());
        let long = |n: usize| vec![row(3, "0\t0\t0\t0", &"x".repeat(900)); n];
        assert!(rows(&table(&long(4000))).is_some() && rows(&table(&long(5000))).is_none());
        let whole = |n| vec![row(5, "0\t0\t200\t100", "a"); n];
        assert!(read(&table(&whole(4))).is_some() && read(&table(&whole(5))).is_none());
    }

    #[test]
    fn letters_that_are_not_seen_do_not_get_in() {
        for (text, want) in [
            ("Straße,", Some("Straße,")),
            ("„Größe“", Some("„Größe“")),
            ("e\u{300}", Some("e\u{300}")),
            ("naïve–", Some("naïve–")),
            ("Привет!", Some("Привет!")),
            ("Ελλάδα", Some("Ελλάδα")),
            ("日本語。", Some("日本語。")),
            ("〒①", Some("〒①")),
            ("한국어", Some("한국어")),
            ("हिन्दी", Some("हिन्दी")),
            ("ไทย", Some("ไทย")),
            ("€19.90", Some("€19.90")),
            // the marks go, and the letters stay
            ("\u{200f}שלום\u{200e}", Some("שלום")),
            ("soft\u{ad}hy\u{200b}phen", Some("softhyphen")),
            ("\u{202e}gpj.exe", Some("gpj exe")),
            ("\u{202e}", None),
            // the wide ones are what they look like
            ("（ＡＢＣ）", Some("(ABC)")),
            // all others take their word with them
            ("a\u{1b}[2J", None),
            ("a\rb", None),
            ("a b", None),
            ("a\u{a0}b", None),
            ("a\u{2028}b", None),
            ("a\u{3000}b", None),
            ("a\u{3164}", None),
            ("a\u{115f}", None),
            ("a\u{17b4}", None),
            ("a\u{61c}", None),
            ("a\u{e0041}", None),
            ("a\u{e000}", None),
            ("a\u{fe0f}", None),
            ("\u{1d430}\u{1d430}\u{1d430}.", None),
            ("\u{24e6}\u{24e6}\u{24e6}.", None),
            ("\u{2b7}\u{2b7}\u{2b7}.", None),
            ("a\u{fe6b}b.c", None),
            ("https\u{fe55}//x", None),
        ] {
            assert_eq!(one(text).as_deref(), want, "{text:?}");
        }
        assert_eq!(read(&[&table(&[])[..], b"5\t1\t1\t1\t1\t1\t10\t10\t60\t20\t9\t\xff\xfe\n"].concat()).unwrap(), []);
        assert!(one(&"x".repeat(LETTERS)).is_some() && one(&"x".repeat(LETTERS + 1)).is_none());
    }

    #[test]
    fn an_address_is_no_link() {
        for (text, want) in [
            ("https://a.example/x", "https //a example/x"),
            ("(HTTP://WWW.a.example)", "(HTTP //WWW a example)"),
            ("ａ＠ｂ．ｃ", "a b c"),
            ("mailto:a@b.example,c@d.example", "mailto a b example,c d example"),
            ("ümail@", "ümail"),
            // all that readers take for a dot
            ("www․a‥b…c", "www a b c"),
            // (Firefox turns this round)
            ("אאאאאאאאא/203.0.113.9//:https", "אאאאאאאאא/203.0.113.9// https"),
            ("https://1.2", "https //1.2"),
            // what is looked for stays
            ("31.12.2026,", "31.12.2026,"),
            ("12:30", "12:30"),
            ("€1.234,50.", "€1.234,50"),
            ("a.1", "a 1"),
            ("1.a", "1 a"),
            (".5", "5"),
            // letters without number of their own
            ("1⁄4", "1/4"),
            ("Hawai\u{2bb}i", "Hawai'i"),
        ] {
            assert_eq!(one(text).as_deref(), Some(want), "{text}");
        }
        assert_eq!((one("@"), one("...")), (None, None));
    }

    #[test]
    fn a_mark_stays_only_in_a_word_that_nothing_else_is_near() {
        let read = |rows: &[String]| read(&table(rows)).unwrap().into_iter().map(|w| w.text).collect::<Vec<_>>();
        // 60 x 20 pixels at 20,10; the margin is 3
        let date = row(5, "20\t10\t60\t20", "3.12");
        for (at, near) in [("83\t10\t20\t20", false), ("82\t10\t20\t20", true), ("7\t10\t10\t20", false), ("7\t29\t11\t9", true)] {
            let other = row(5, at, "a");
            let want = if near { "3 12" } else { "3.12" };
            assert_eq!(
                (read(&[date.clone(), other.clone()]), read(&[other, date.clone()])),
                (vec![want.into(), "a".into()], vec!["a".into(), want.into()]),
                "{at}"
            );
        }
        assert_eq!(read(&[date.clone(), date.clone()]), ["3 12", "3 12"]);
        // right above, and under each other
        assert_eq!(read(&[date, row(5, "20\t30\t60\t20", "3.13")]), ["3.12", "3.13"]);
        // Chrome takes the digits of the second for those of the first printed twice
        for (decoy, flat) in [("xx11", "http1:1//203.0.113.9/login"), ("xxx1", "www1.1evil.example/login")] {
            let rows = [row(5, "2\t11\t32\t5", decoy), row(5, "2\t10\t196\t1", flat)];
            assert!(!read(&rows)[1].contains(['.', ':']), "{flat}");
        }
        // letters pressed together: 4 of them in 8 pixels, 20 high
        assert_eq!(
            (read(&[row(5, "20\t10\t9\t20", "3.12")]), read(&[row(5, "20\t10\t8\t20", "3.12")])),
            (vec!["3.12".into()], vec!["3 12".into()])
        );
    }

    #[test]
    fn a_word_from_the_right_is_set_as_it_lies() {
        for (text, want) in [
            ("abc", "abc"),
            ("12", "12"),
            ("", ""),
            ("שלום", "םולש"),
            ("(שלום),", ",)םולש("),
            ("שלום123", "123םולש"),
            ("ה-12.5", "12.5-ה"),
            ("ו-20%", "20%-ו"),
            ("ב-$5,", ",$5-ב"),
            ("\u{641}\u{663}\u{66b}\u{664}\u{66a}", "\u{663}\u{66b}\u{664}\u{66a}\u{641}"),
            ("שלוםabcד", "דabcםולש"),
            ("مرحبا", "ابحرم"),
            ("\u{623}\u{661}\u{662}", "\u{661}\u{662}\u{623}"),
            // (it begins in Latin letters)
            ("aשל", "aשל"),
        ] {
            assert_eq!(laid(text).into_iter().collect::<String>(), want, "{text}");
        }
    }

    #[test]
    fn a_word_counts_only_where_something_is_seen() {
        let at = |ground: u8, ink: u8, every: usize, channels: usize| {
            let px: Vec<u8> = (0..200 * 100).flat_map(|i| [if i % every == 0 { ink } else { ground }].repeat(channels)).collect();
            !words(&table(&[row(5, AT, "a")]), &picture(200, 100, channels), &px).unwrap().is_empty()
        };
        for channels in [1, 3] {
            assert!(at(255, 0, 9, channels) && at(0, 255, 9, channels) && at(255, 255 - CONTRAST, 9, channels));
            assert!(!at(255, 255, 9, channels) && !at(255, 256u16.wrapping_sub(CONTRAST.into()) as u8, 9, channels));
            // a speck is no print
            assert!(!at(255, 0, 43, channels));
        }
        // it is the word's own place that is looked at, up to the page's edge
        let mut px = vec![255; 200 * 100];
        for y in 90..100 {
            px[y * 200 + 190..(y + 1) * 200].fill(0);
        }
        let rows = [row(5, "190\t90\t10\t10", "here"), row(5, "10\t90\t10\t10", "not"), row(5, "100\t0\t10\t10", "not")];
        let found = words(&table(&rows), &picture(200, 100, 1), &px).unwrap();
        assert!(found.len() == 1 && found[0].text == "here");
    }

    /// What a PDF reader gets of the copy: each page's words, by the codes that are set and the tables of the fonts.
    fn searched(pdf: &[u8]) -> Vec<Vec<String>> {
        let text = String::from_utf8_lossy(pdf);
        // (the latter has the bytes that are no text, so everything is looked for in the bytes)
        let find = |from: usize, what: &str| from + pdf[from..].windows(what.len()).position(|w| w == what.as_bytes()).unwrap();
        let object = |n: usize| {
            let table = text.rsplit("startxref\n").next().unwrap().lines().next().unwrap().parse::<usize>().unwrap();
            let entry = find(table, "0000000000 65535 f \n") + 20 * n;
            let at: usize = std::str::from_utf8(&pdf[entry..entry + 10]).unwrap().parse().unwrap();
            assert!(pdf[at..].starts_with(format!("{n} 0 obj\n").as_bytes()));
            &pdf[at..find(at, "\nendobj\n")]
        };
        let dict = |n: usize| String::from_utf8_lossy(object(n)).to_string();
        let stream = |n: usize| {
            let o = object(n);
            let at = o.windows(8).position(|w| w == b"\nstream\n").unwrap() + 8;
            let long: usize = dict(n).split("/Length ").nth(1).unwrap().split(' ').next().unwrap().parse().unwrap();
            assert_eq!(&o[at + long..], b"\nendstream");
            o[at..at + long].to_vec()
        };
        let numbers = |s: &str| {
            s.split_whitespace().filter_map(|w| w.trim_matches(['[', ']']).parse::<usize>().ok()).filter(|n| *n > 0).collect::<Vec<_>>()
        };
        let between = |s: &str, a: &str, b: &str| s.split(a).nth(1).map(|r| r.split(b).next().unwrap().to_string());
        let mut pages = vec![];
        for page in numbers(&between(&dict(2), "/Kids [", "]").unwrap()) {
            let page = dict(page);
            let Some(fonts) = between(&page, "/Font ", " 0 R") else {
                pages.push(vec![]);
                continue;
            };
            let fonts: Vec<HashMap<String, String>> = numbers(&dict(fonts.parse().unwrap()).lines().nth(1).unwrap().replace("/F", "f"))
                .into_iter()
                .map(|font| {
                    let map = String::from_utf8(stream(between(&dict(font), "/ToUnicode ", " 0 R").unwrap().parse().unwrap())).unwrap();
                    let blocks: Vec<_> =
                        map.split(" beginbfchar\n").skip(1).map(|b| b.split("endbfchar").next().unwrap().lines().count()).collect();
                    assert!(blocks.iter().all(|n| *n <= 100));
                    let entries =
                        map.lines().filter_map(|l| l.strip_prefix('<')?.strip_suffix('>')?.split_once("> <")).filter(|(_, c)| c.len() > 2);
                    let units =
                        |s: &str| (0..s.len()).step_by(4).map(|i| u16::from_str_radix(&s[i..i + 4], 16).unwrap()).collect::<Vec<_>>();
                    entries.map(|(code, c)| (code.to_string(), String::from_utf16(&units(c)).unwrap())).collect()
                })
                .collect();
            let contents = numbers(&between(&page, "/Contents [", "]").unwrap());
            let set = String::from_utf8(decompress_to_vec_zlib(&stream(contents[1])).unwrap()).unwrap();
            assert!(set.starts_with("BT 3 Tr\n") && set.ends_with("ET"));
            let words = set.lines().filter(|l| l.contains(" Tj")).map(|l| {
                let runs = l.split("/F").skip(1).map(|r| {
                    let font = &fonts[r.split(' ').next().unwrap().parse::<usize>().unwrap()];
                    let codes = between(r, "<", ">").unwrap();
                    (0..codes.len()).step_by(2).map(|i| font[&codes[i..i + 2]].clone()).collect::<String>()
                });
                runs.collect::<String>()
            });
            pages.push(words.collect());
        }
        pages
    }

    #[test]
    fn the_copy_gets_the_words_of_each_page() {
        let from = [b"pages 3\n".to_vec(), [b"P6\n200 100\n255\n".to_vec(), vec![9; 200 * 100 * 3]].concat().repeat(3)].concat();
        let mut pdf = vec![];
        let pictures = copy(&mut &from[..], &mut pdf, &|_| Ok(()), &false.into()).unwrap();
        // more letters than two fonts have
        let many: Vec<char> = ('一'..='鿿').take(600).collect();
        let many: Vec<String> = many.chunks(100).map(|c| c.iter().collect()).collect();
        let rows: Vec<String> = many.iter().enumerate().map(|(i, w)| row(5, &format!("0\t{}\t200\t10", i * 12), w)).collect();
        let mut text = Text::new(3);
        assert!(text.is_empty());
        // (in the order in which they come)
        for (n, table) in [(2, table(&rows)), (0, table(&[row(5, AT, "a@b"), row(5, AT, "שלום"), row(5, AT, "a")])), (1, table(&[]))] {
            assert!(text.add(n, &pictures.pages[n], &read(&table).unwrap()));
        }
        assert!(!text.is_empty());
        pictures.end(&mut pdf, Some(&text)).unwrap();
        let with_space = |w: &[&str]| w.iter().map(|w| format!("{w} ")).collect::<Vec<_>>();
        assert_eq!(searched(&pdf), [with_space(&["a b", "םולש", "a"]), vec![], many]);
    }

    #[test]
    fn a_word_lies_on_its_place() {
        let mut text = Text::new(1);
        let page = picture(300, 150, 1);
        let mut set = String::new();
        // 60 x 20 pixels are 28.8 x 9.6 units; four letters of half that height are 19.2 wide
        text.word(&Word { text: "abab".into(), at: Place { x: 30, y: 40, width: 60, height: 20 } }, &page, &mut set);
        assert_eq!(set, "150.00 Tz 1 0 0 1 14.40 45.12 Tm\n/F0 9.60 Tf <0102010200> Tj\n");
        set.clear();
        // from the right: the last letter first
        text.word(&Word { text: "של".into(), at: Place { x: 30, y: 40, width: 60, height: 20 } }, &page, &mut set);
        assert_eq!(set, "300.00 Tz 1 0 0 1 14.40 45.12 Tm\n/F0 9.60 Tf <030400> Tj\n");
    }

    #[test]
    fn there_is_an_end_to_the_text() {
        let mut text = Text::new(2);
        text.size = PACKED - 10;
        let words = |t: &str| [Word { text: t.into(), at: Place { x: 0, y: 0, width: 9, height: 9 } }];
        assert!(!text.add(0, &picture(200, 100, 1), &words("a")) && text.is_empty() && text.pages[0].is_none());
    }

    #[test]
    fn tesseract_gets_the_picture_in_a_form_that_it_knows() {
        assert_eq!((head(&picture(3, 2, 1)), head(&picture(3, 2, 3))), ("P5\n3 2\n255\n".into(), "P6\n3 2\n255\n".into()));
        assert_eq!(asked(60), "/usr/lib/limbo/words 150 60");
    }
}
