#![no_main]
// the pages that a guest drew of a PDF
libfuzzer_sys::fuzz_target!(|data: &[u8]| limbo::fuzzing::harmless(data));
