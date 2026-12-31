#![no_main]
// the table of words that a guest read on a page
libfuzzer_sys::fuzz_target!(|data: &[u8]| limbo::fuzzing::harmless_text(data));
