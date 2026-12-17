//! JSON's escapes, read before a scan: the scan gets a text as the model reads it.
//!
//! JSON writes a line break or a tab as two characters, some writers a slash as `\/`, and any letter or digit can be a
//! `\uXXXX`. In a scan, a word or a number never runs into the letter of the escape before it, and `\uXXXX` and `\/` go
//! as the characters they stand for:
//!
//! - JSON that masked text is never written back into is read in place: it stays JSON, and hardly grows.
//! - Any other text goes as it was sent, so that a mask can be written back into it. On a new line, the places around
//!   its escapes follow once more, with the escapes read ([`again`]). So does JSON that stands inside JSON.
//! - A terminal's colour code ends in a letter too, and is read the second way. In JSON, a number after it is also set
//!   apart in place. A word is not: its first letter could be the one the code seems to end with.
//!
//! All of it takes time in proportion to the text: no run of backslashes is walked again for each of its characters.

use std::borrow::Cow;
use std::ops::Range;

use serde::de::IgnoredAny;

/// How many characters on each side of an escape are scanned once more.
const AROUND: usize = 256;
/// How many times a text is read: an escape can be written in escapes.
const PASSES: usize = 4;
const ESC: char = '\u{1b}';

/// What an escape stands for.
enum Meaning {
    Character(char),
    /// A terminal's colour code, which shows nothing itself.
    Colour,
}

/// `text` as a scan gets it, and what reading its escapes adds, for a line of its own. `fixed` says that masked text is
/// never written back into it, so JSON is read in place.
pub(crate) fn read(text: &str, fixed: bool) -> (Cow<'_, str>, Option<String>) {
    if !(fixed && has_json_escapes(text)) {
        return (Cow::Borrowed(text), again(text));
    }
    let json = characters(text);
    let shown = apart(&json, false);
    let more = again(&shown);
    (Cow::Owned(if more.is_some() { apart(&json, true) } else { shown }), more)
}

/// Whether all of `text` is JSON, with a backslash in it.
fn has_json_escapes(text: &str) -> bool {
    text.contains('\\')
        && text.trim_start().starts_with(['{', '[', '"'])
        && serde_json::from_str::<IgnoredAny>(text).is_ok()
}

/// JSON with every character it has no need to escape as itself: it is still JSON.
fn characters(json: &str) -> String {
    let (mut out, mut from) = (String::with_capacity(json.len()), 0);
    for (start, meaning, end) in escapes(json) {
        if let Meaning::Character(c @ ' '..) = meaning {
            out.push_str(&json[from..start]);
            if matches!(c, '"' | '\\') {
                out.push('\\');
            }
            out.push(c);
            from = end;
        }
    }
    out + &json[from..]
}

/// JSON with a space after the escape of a line break, a tab or another control character where the next character
/// would run into it and, with `codes`, after a colour code that a number follows. It is still JSON, and hardly longer.
fn apart(json: &str, codes: bool) -> String {
    let (mut out, mut from) = (String::with_capacity(json.len()), 0);
    for (_, meaning, end) in escapes(json) {
        let runs_on = match meaning {
            Meaning::Character(c) => c < ' ' && sticks(json, end),
            Meaning::Colour => codes && json[end..].starts_with(|c: char| c.is_ascii_digit()),
        };
        if runs_on {
            out.push_str(&json[from..end]);
            out.push(' ');
            from = end;
        }
    }
    out + &json[from..]
}

/// The escapes of a JSON text, but for those of a quote and a backslash: where each starts, what it stands for, and
/// where it ends.
fn escapes(json: &str) -> impl Iterator<Item = (usize, Meaning, usize)> + '_ {
    let mut at = 0;
    std::iter::from_fn(move || loop {
        let start = at + json.get(at..)?.find('\\')?;
        match escape(json, start + 1) {
            Some((meaning, end)) => {
                at = end;
                return Some((start, meaning, end));
            }
            None => at = start + 2,
        }
    })
}

/// What reading its escapes adds to a text that goes as it was sent: the places around them once more, with those
/// escapes read, then the same for what came out, a few times at most; `None` when there are none to read. An escape is
/// any run of backslashes (JSON inside JSON) and a `uXXXX`, a slash, or the letter of a control character that what
/// follows would run into. So is a terminal's colour code that what follows would run into, or that stands right behind
/// a word, a number or another such code.
pub(crate) fn again(text: &str) -> Option<String> {
    reading(text, &vec![false; text.len()]).map(|reading| reading.text)
}

/// For each byte of what [`again`] adds to `text`, whether what it stands for is masked in `copy`, a masked copy of
/// `text`. What is read, and how, follows the text as it was sent, never its masks.
pub(crate) fn masked(text: &str, copy: &str) -> Vec<bool> {
    let mut masked = Vec::with_capacity(text.len());
    let mut copy = copy.chars();
    for sent in text.chars() {
        masked.resize(masked.len() + sent.len_utf8(), copy.next() != Some(sent));
    }
    reading(text, &masked).map_or_else(Vec::new, |reading| reading.masked)
}

/// What is read of a text, as it is put together, and for each of its bytes whether what it stands for is masked.
#[derive(Default)]
struct Reading {
    text: String,
    masked: Vec<bool>,
}

impl Reading {
    /// Adds a stretch of the text that is read, as it is.
    fn keep(&mut self, text: &str, masked: &[bool], at: Range<usize>) {
        self.text.push_str(&text[at.clone()]);
        self.masked.extend_from_slice(&masked[at]);
    }

    fn put(&mut self, c: char, masked: bool) {
        self.text.push(c);
        self.masked.resize(self.text.len(), masked);
    }
}

/// All the passes of [`again`]. A character that stands for nothing in the text (a space, the end of a line) hides
/// nothing in it either, so it counts as masked.
fn reading(text: &str, masked: &[bool]) -> Option<Reading> {
    let mut out = read_once(text, masked)?;
    let mut start = 0;
    for _ in 1..PASSES {
        let Some(next) = read_once(&out.text[start..], &out.masked[start..]) else { break };
        out.put('\n', true);
        start = out.text.len();
        out.text.push_str(&next.text);
        out.masked.extend(next.masked);
    }
    Some(out)
}

/// One pass of [`again`]. Places that meet are one; any others stand on lines of their own.
fn read_once(text: &str, masked: &[bool]) -> Option<Reading> {
    let mut out = Reading::default();
    let mut last = None; // the byte after the last escape that was read, and whether that was a colour code
    let mut at = 0;
    while let Some(i) = text[at..].find(['\\', ESC]).map(|n| at + n) {
        let run = text[i..].len() - text[i..].trim_start_matches('\\').len();
        let found = match run {
            0 => colour(text, i + 1).map(|end| (Meaning::Colour, end)),
            _ => escape(text, i + run),
        };
        let Some((meaning, end)) = found else {
            at = i + run.max(1);
            continue;
        };
        at = end;
        let (before, behind_a_code) = match last {
            Some((from, code)) if from == i => (out.text.chars().next_back(), code),
            _ => (text[..i].chars().next_back(), false),
        };
        // A control character or a colour code matters only to what would run into its last letter or digit. A colour
        // code also matters to the word or the number that it can stand in.
        let code = matches!(meaning, Meaning::Colour);
        let stands_in = code && (behind_a_code || before.is_some_and(in_a_word));
        if !stands_in && !matches!(meaning, Meaning::Character(' '..)) && !sticks(text, end) {
            continue;
        }
        match last {
            Some((from, _)) if text[from..i].chars().nth(2 * AROUND).is_none() => out.keep(text, masked, from..i),
            _ => {
                if let Some((from, _)) = last {
                    out.keep(text, masked, from..ahead(text, from));
                    out.put('\n', true);
                }
                out.keep(text, masked, back(text, i)..i);
            }
        }
        // 1, 2, 4 or 8 backslashes are one escape, written at some depth of JSON in JSON. Of any other number, one is
        // the text's own.
        let own = usize::from(run > 0 && !run.is_power_of_two());
        out.keep(text, masked, i..i + own);
        match meaning {
            Meaning::Character(c) => out.put(c, masked[i + own..end].contains(&true)),
            // Taken out, a colour code parts two words, or a word and a number; a number it stands in goes as one.
            Meaning::Colour => match (before, character_at(text, end)) {
                (Some(a), Some(b)) if a.is_numeric() && b.is_numeric() => {}
                (Some(a), Some(b)) if in_a_word(a) && in_a_word(b) => out.put(' ', true),
                _ => {}
            },
        }
        last = Some((end, code));
    }
    let (from, _) = last?;
    out.keep(text, masked, from..ahead(text, from));
    Some(out)
}

fn in_a_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// The character at byte `at` as it reads: the one that an escape there stands for, or the one that is there.
fn character_at(text: &str, at: usize) -> Option<char> {
    let letter = text.len() - text[at..].trim_start_matches('\\').len();
    match escape(text, letter) {
        Some((Meaning::Character(c), _)) if letter > at => Some(c),
        _ => text[at..].chars().next(),
    }
}

/// The byte where the characters around byte `at` start, or end.
fn back(text: &str, at: usize) -> usize {
    text[..at].char_indices().rev().nth(AROUND - 1).map_or(0, |(i, _)| i)
}

fn ahead(text: &str, at: usize) -> usize {
    text[at..].char_indices().nth(AROUND).map_or(text.len(), |(i, _)| at + i)
}

/// What the escape whose letter stands at byte `at`, behind its backslashes, stands for, and the byte after it.
fn escape(text: &str, at: usize) -> Option<(Meaning, usize)> {
    let c = match text.as_bytes().get(at)? {
        b'/' => '/',
        b'n' => '\n',
        b'r' => '\r',
        b't' => '\t',
        b'f' => '\u{c}',
        b'b' => '\u{8}',
        b'u' => {
            let (c, end) = character(text, at)?;
            let code = if c == ESC { colour(text, end) } else { None };
            return Some(code.map_or((Meaning::Character(c), end), |end| (Meaning::Colour, end)));
        }
        _ => return None,
    };
    Some((Meaning::Character(c), at + 1))
}

/// The character of the `uXXXX` at byte `at`, and the byte after it. Two halves of a pair are one character, the second
/// behind backslashes of its own; half a pair is U+FFFD.
fn character(text: &str, at: usize) -> Option<(char, usize)> {
    let unit = |at: usize| {
        let hex = text.get(at..at + 5)?.strip_prefix('u')?;
        hex.bytes().try_fold(0, |unit, b| Some(unit << 4 | char::from(b).to_digit(16)?))
    };
    let first = unit(at)?;
    let end = at + 5;
    if (0xd800..0xdc00).contains(&first) {
        let low = text.len() - text[end..].trim_start_matches('\\').len();
        if let Some(second) = unit(low).filter(|second| low > end && (0xdc00..0xe000).contains(second)) {
            return char::from_u32(0x10000 + ((first - 0xd800) << 10) + second - 0xdc00).map(|c| (c, low + 5));
        }
    }
    Some((char::from_u32(first).unwrap_or(char::REPLACEMENT_CHARACTER), end))
}

/// The byte after a terminal's colour code whose `[` stands at byte `at`, behind its ESC: digits, `;`, `:` and `?`,
/// then a letter.
fn colour(text: &str, at: usize) -> Option<usize> {
    let code = text.get(at..)?.strip_prefix('[')?.trim_start_matches(|c: char| c.is_ascii_digit() || ";:?".contains(c));
    code.starts_with(|c: char| c.is_ascii_alphabetic()).then(|| text.len() - code.len() + 1)
}

/// Whether what stands at byte `at` would run into the last letter or digit of an escape right before it: anything but
/// white space, a quote or another escape, unless that one is a `\uXXXX`, which is read as its character.
fn sticks(text: &str, at: usize) -> bool {
    let next = text[at..].trim_start_matches('\\');
    if next.len() < text.len() - at {
        return next.starts_with('u');
    }
    next.starts_with(|c: char| !c.is_whitespace() && c != '"')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_are_read_again() {
        for (text, want) in [
            (r#"{"note": "The card\n4111 1111\nthanks"}"#, "{\"note\": \"The card\n4111 1111\nthanks\"}"),
            (r"x\r\n4 x\t4 x\f4 x\b4 \n\n4", "x\\r\n4 x\t4 x\u{c}4 x\u{8}4 \\n\n4"),
            (r"https:\/\/x.test\/a", "https://x.test/a"),
            (r"\u0034\u0031\u0031\u0031 \u0442\u0435\u043A\u0441\u0442", "4111 текст"),
            (r"a\u0007b \u0007 c", "a\u{7}b \\u0007 c"),
            (r"x\n\u0034111", "x\n4111"),
            // Two halves of a pair, and halves alone.
            (r"x\ud83d\ude00y \\ud83d\\ude00", "x\u{1f600}y \u{1f600}"),
            (r"\ud83dx \ude00\ud83d \ud83d\u0041", "\u{fffd}x \u{fffd}\u{fffd} \u{fffd}A"),
            // JSON inside JSON: 1, 2, 4 or 8 backslashes are one escape; of any other number, one is the text's own.
            (r#"{"b":"{\"card\":\"x\\n4111\"}"}"#, "{\"b\":\"{\\\"card\\\":\\\"x\n4111\\\"}\"}"),
            (r"\\\\n4 \\\\\\\\n4 x\\\\/y", "\n4 \n4 x/y"),
            (r"x\\\u0034111 \\\\\n4", "x\\4111 \\\n4"),
            // An escape written in escapes: what came out is read again.
            (r"x\u005cn4111", "x\\n4111\nx\n4111"),
            (r"\u005cu005cu005cu0034", "\\u005cu005cu0034\n\\u005cu0034\n\\u0034\n4"),
        ] {
            assert_eq!(again(text).as_deref(), Some(want), "{text}");
        }
    }

    #[test]
    fn what_nothing_runs_into_is_left() {
        for text in [
            "",
            "plain",
            "a\\n b\\t\nc\\r",
            "\"a\\n\"",
            r"a\n\n\t\\",
            r"C:\Users\max 100\% \x41 \u12 \u12g4",
            r"\\\\\\\\\",
        ] {
            assert_eq!(again(text), None, "{text}");
        }
        for text in ["an ESC alone \u{1b} and [32m", "ok. \u{1b}[0m done \u{1b}[0m", "\u{1b}[1;1", "\u{1b}[4111 1111"] {
            assert_eq!(again(text), None, "{text:?}");
        }
    }

    #[test]
    fn colour_codes_are_taken_out() {
        for (text, want) in [
            ("so\u{1b}[1mbold\u{1b}[0m, 4\u{1b}[01;31m\u{1b}[K2, слово\u{1b}[32m4", "so bold, 42, слово 4"),
            // Right behind a word, a number or another code, one is taken out whatever follows it.
            ("\u{1b}[31m4111\u{1b}[0m 1111", "4111 1111"),
            ("4111\u{1b}[m\u{1b}[K 1111 5\u{1b}[0m", "4111 1111 5"),
            ("bold\u{1b}[0m text\u{1b}[0m", "bold text"),
            ("ok. \u{1b}[1m\u{1b}[0m 5", "ok.  5"),
            (r"4\u001b[1m1\\u001b[0m 5", "41 5"),
            (r"\u0034\u001b[0m 1", "4 1"),
            (r"\u002e\u001b[0m 1", ".\\u001b[0m 1"),
            // A word after a number is parted from it, also when its first letter is an escape.
            ("4\u{1b}[0mth 4\u{1b}[1m\u{1b}[0mth", "4 th 4 th"),
            ("4\u{1b}[0m\\u0074h", "4 th"),
            ("4\u{1b}[0m\\n5", "4\n5"),
        ] {
            assert_eq!(again(text).as_deref(), Some(want), "{text:?}");
        }
        let json = r#"{"a":"so\u001b[1mbold 4\u001b[1m2","b":"\u001B\u005b\u0033m5"}"#;
        let (shown, added) = read(json, true);
        assert_eq!(
            shown, r#"{"a":"so\u001b[1mbold 4\u001b[1m 2","b":"\u001B[3m 5"}"#,
            "a number is, in JSON, and a word is left"
        );
        assert_eq!(added.as_deref(), Some(r#"{"a":"so bold 42","b":"5"}"#));
    }

    #[test]
    fn a_mask_is_where_what_it_covers_is_read() {
        for (text, copy, want) in [
            ("no 41\u{1b}[0m. Yes", "no XX\u{1b}[0m. Yes", "no XX. Yes"),
            (r"M\u00fcller\n5é6\/7", r"M\u00XXller\nXX6\/X", "MXller\nXX6/X"),
            (r"x\\\n4", r"x\X\n4", "x\\X4"),
            (r"x\\\n4", r"xX\\n4", "xX\n4"),
            // What is put in covers nothing of the text, so a mask may lie over it.
            ("4\u{1b}[0mth", "X\u{1b}[0mXX", "XXXX"),
            (r"4\n5", r"4\n5", "4\n5"),
        ] {
            let (added, masked) = (again(text).unwrap(), masked(text, copy));
            let shown: String = added.char_indices().map(|(at, c)| if masked[at] { 'X' } else { c }).collect();
            assert_eq!((shown.as_str(), masked.len()), (want, added.len()), "{text:?}");
        }
        // The same over the passes: what an escape in an escape stands for is masked with it.
        let (text, copy) = (r"x\u005cn4111", r"x\u005cnXX11");
        assert_eq!(again(text).unwrap(), "x\\n4111\nx\n4111");
        let masked = masked(text, copy);
        let places: Vec<usize> = (0..masked.len()).filter(|at| masked[*at]).collect();
        assert_eq!(places, [3, 4, 7, 10, 11], "and the line between them");
    }

    #[test]
    fn only_the_places_around_an_escape_are_read_again() {
        let row = |c: &str, n: usize| c.repeat(n);
        let one = row("a", 1000) + r"\n4" + &row("b", 1000);
        assert_eq!(again(&one), Some(row("a", 256) + "\n4" + &row("b", 255)));
        // Places that meet are one; characters are counted, not bytes.
        for c in ["b", "é", "€", "\u{1f600}"] {
            let near = again(&(row("a", 300) + r"\n4" + &row(c, 511) + r"\/" + &row("d", 300)));
            assert_eq!(near, Some(row("a", 256) + "\n4" + &row(c, 511) + "/" + &row("d", 256)), "{c}");
            let far = again(&(row("a", 300) + r"\n4" + &row(c, 512) + r"\/" + &row("d", 300)));
            let two = [row("a", 256) + "\n4" + &row(c, 255), row(c, 256) + "/" + &row("d", 256)].join("\n");
            assert_eq!(far, Some(two), "{c}");
        }
    }

    #[test]
    fn json_is_read_in_place_and_stays_json() {
        for (json, want) in [
            (r#"{"a":"x\r\n4","\tb":["\b\f","\f4\f"]}"#, r#"{"a":"x\r\n 4","\t b":["\b\f","\f 4\f"]}"#),
            (r#" {"u":"https:\/\/x.test\/a\/"} "#, r#" {"u":"https://x.test/a/"} "#),
            (r#"{"a\u0062\n":"\u0022b\u005Cc\u0001d\\ \"\u000a"}"#, r#"{"ab\n":"\"b\\c\u0001 d\\ \"\u000a"}"#),
            (r#"["\n\u0034","\u0034\n\\","\ud83d\ude00\ud83d"]"#, "[\"\\n 4\",\"4\\n\\\\\",\"\u{1f600}\u{fffd}\"]"),
            (r#""x\n4""#, r#""x\n 4""#),
        ] {
            assert_eq!(read(json, true), (Cow::Borrowed(want), None), "{json}");
            assert!(serde_json::from_str::<IgnoredAny>(want).is_ok(), "{want}");
            assert_eq!(read(json, false).0, json, "a text that can be masked goes as it was sent");
        }
        for text in [r#"{"a":"x\n4"#, r#"{"a":"x\n4"} and more"#, r"x\n4"] {
            assert_eq!(read(text, true).0, text, "no JSON, or not all of it");
            assert_eq!(read(text, true).1, again(text));
        }
    }
}
