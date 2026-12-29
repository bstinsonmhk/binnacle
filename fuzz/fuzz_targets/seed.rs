//! No file may crash the reader, and one that is accepted has to mean the same after it
//! was written out in its canonical form.
#![no_main]

use std::path::Path;

use binnacle_dns::{dns::Question, seed::Seed, zone::Zones};
use hickory_proto::rr::{DNSClass, LowerName, RecordType};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    let path = Path::new("seed.yaml");
    let seed = match Seed::parse(bytes, path) {
        Ok(seed) => seed,
        Err(error) => {
            assert!(!error.to_string().is_empty());
            return;
        }
    };
    let text = seed.to_yaml();
    let again = Seed::parse(text.as_bytes(), path);
    assert_eq!(again.as_ref(), Ok(&seed), "written as:\n{text}");
    let zones = Zones::new(&seed);
    let names = seed.zones().iter().flat_map(|zone| &zone.entries);
    if let Some(entry) = names.last() {
        for record_type in [RecordType::A, RecordType::TXT, RecordType::DS] {
            let _ = zones.answer(&Question {
                name: LowerName::new(&entry.name),
                record_type,
                class: DNSClass::IN,
            });
        }
    }
});
