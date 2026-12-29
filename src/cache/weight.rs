//! Estimates how much memory a stored reply uses.
//!
//! The byte bound is only as good as this estimate, and whoever runs a zone
//! chooses the reply. Parsed records can take far more memory than their wire
//! form: a TXT record made of one-letter strings takes 24 times as much. So parts
//! that are small on the wire but cost an allocation or a tree node each are
//! counted one by one. When in doubt this errs on the high side.

use std::mem::size_of;

use hickory_proto::{
    dnssec::rdata::DNSSECRData,
    rr::{
        Name, RData, Record, RecordType,
        rdata::svcb::{SVCB, SvcParamKey, SvcParamValue},
    },
    serialize::binary::{BinEncodable, BinEncoder},
};

use crate::dns::{Question, Reply};

/// Memory per entry outside the reply and the question's name: moka's nodes, the
/// key and the entry itself. Measured with moka 0.12.16.
const ENTRY_OVERHEAD: usize = 640;
/// The smallest block a typical allocator hands out.
const ALLOCATION: usize = 32;
/// Memory per record type in the sorted set of an NSEC or NSEC3 record.
const TYPE_IN_SET: usize = 14;
/// Memory for a set of types however few it holds: the first node of the tree,
/// and the copy of the wire form that Hickory keeps beside it.
const TYPE_SET: usize = 3 * ALLOCATION;

/// The estimate, in bytes. `u32::MAX` stands for anything too large to count.
pub(super) fn weigh(question: &Question, reply: &Reply) -> u32 {
    let records = weigh_records(reply.answers.iter().chain(&reply.authorities));
    let total = records.saturating_add(ENTRY_OVERHEAD + name(&question.name));
    u32::try_from(total).unwrap_or(u32::MAX)
}

/// The same for records alone.
pub(crate) fn weigh_records<'a>(records: impl Iterator<Item = &'a Record>) -> usize {
    let mut total = 0;
    let mut wire = Vec::new();
    for record in records {
        // A new encoder each time, or name compression would hide repeated names.
        wire.clear();
        if record.data.emit(&mut BinEncoder::new(&mut wire)).is_err() {
            return usize::MAX;
        }
        total += size_of::<Record>() + name(&record.name) + wire.len() + small_parts(&record.data);
    }
    total
}

/// A name keeps up to 32 bytes, and the ends of up to 24 labels, inside itself.
fn name(name: &Name) -> usize {
    let bytes = match name.len() {
        0..=32 => 0,
        length => length + ALLOCATION,
    };
    let ends = match name.iter().len() {
        0..=24 => 0,
        labels => labels + ALLOCATION,
    };
    bytes + ends
}

/// Memory for the data of a record beyond the size it has on the wire.
fn small_parts(data: &RData) -> usize {
    match data {
        RData::A(_) | RData::AAAA(_) => 0,
        // Two names, and the encoder writes the second one short if it can.
        RData::SOA(soa) => name(&soa.mname) + name(&soa.rname),
        // Three strings and a name.
        RData::NAPTR(_) => 4 * ALLOCATION,
        RData::TXT(txt) => txt.txt_data.len() * (size_of::<Box<[u8]>>() + ALLOCATION),
        RData::SVCB(svcb) => service_parameters(svcb),
        RData::HTTPS(https) => service_parameters(&https.0),
        RData::CSYNC(csync) => type_set(csync.type_bit_maps.iter()),
        RData::DNSSEC(DNSSECRData::NSEC(nsec)) => ALLOCATION + type_set(nsec.type_bit_maps()),
        // The salt and the hash.
        RData::DNSSEC(DNSSECRData::NSEC3(nsec3)) => {
            2 * ALLOCATION + type_set(nsec3.type_bit_maps())
        }
        // No other type has more than two names, strings or blobs.
        _ => 2 * ALLOCATION,
    }
}

fn type_set(types: impl Iterator<Item = RecordType>) -> usize {
    TYPE_SET + types.count() * TYPE_IN_SET
}

fn service_parameters(svcb: &SVCB) -> usize {
    svcb.svc_params
        .iter()
        .map(|(_, value)| {
            let parts = match value {
                SvcParamValue::Alpn(alpn) => alpn.0.len() * (size_of::<String>() + ALLOCATION),
                SvcParamValue::Mandatory(keys) => keys.0.len() * size_of::<SvcParamKey>(),
                _ => 0,
            };
            size_of::<(SvcParamKey, SvcParamValue)>() + ALLOCATION + parts
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use hickory_proto::rr::rdata::TXT;

    use super::*;
    use crate::cache::testing::{cname, positive, question, record, soa};

    #[test]
    fn memory_hidden_from_the_wire_size_is_counted() {
        let plain = weigh(&question("a.test."), &positive(1));
        assert!((900..1200).contains(&plain), "{plain}");

        // 2,000 bytes on the wire, 48,000 in memory.
        let mut reply = positive(1);
        let strings = TXT::try_new((0..1000).map(|_| *b"x")).unwrap();
        reply.answers = vec![record(1, RData::TXT(strings))];
        assert!(weigh(&question("a.test."), &reply) > 48_000);

        // Compression must not hide long names that repeat.
        let long = format!("{0}.{0}.{0}.test.", "x".repeat(60));
        let mut reply = positive(1);
        let mut one = reply.answers[0].clone();
        one.name = long.parse().unwrap();
        reply.answers = vec![one; 100];
        assert!(weigh(&question("a.test."), &reply) > 100 * (280 + 188));
        assert_eq!(reply.answers[0].record_type(), RecordType::A);
    }

    /// Each part that costs memory is counted once per occurrence. The sum is
    /// spelled out so that a changed operator or a dropped arm cannot hide.
    #[test]
    fn every_kind_of_small_part_is_counted() {
        use hickory_proto::{
            dnssec::{
                Nsec3HashAlgorithm,
                rdata::{NSEC, NSEC3},
            },
            rr::rdata::{
                CSYNC, HTTPS,
                svcb::{Alpn, Mandatory},
            },
        };
        let types = || (1000..1010).map(RecordType::from);
        let parameter = size_of::<(SvcParamKey, SvcParamValue)>() + ALLOCATION;
        let svcb = || {
            SVCB::new(
                1,
                Name::root(),
                vec![
                    (
                        SvcParamKey::Mandatory,
                        SvcParamValue::Mandatory(Mandatory(vec![SvcParamKey::Port; 3])),
                    ),
                    (
                        SvcParamKey::Alpn,
                        SvcParamValue::Alpn(Alpn(vec!["h2".to_owned(); 5])),
                    ),
                    (SvcParamKey::Port, SvcParamValue::Port(443)),
                ],
            )
        };
        let in_svcb =
            3 * parameter + 3 * size_of::<SvcParamKey>() + 5 * (size_of::<String>() + ALLOCATION);
        let nsec3 = NSEC3::try_new(
            Nsec3HashAlgorithm::SHA1,
            false,
            0,
            vec![],
            vec![9; 20],
            types(),
        )
        .unwrap();
        for (what, data, expected) in [
            ("a", positive(1).answers[0].data.clone(), 0),
            ("cname", cname(1).data, 64),
            ("soa, short names", soa(1, 1).data, 0),
            (
                "txt",
                RData::TXT(TXT::try_new((0..4).map(|_| *b"x")).unwrap()),
                4 * (size_of::<Box<[u8]>>() + ALLOCATION),
            ),
            ("svcb", RData::SVCB(svcb()), in_svcb),
            ("https", RData::HTTPS(HTTPS(svcb())), in_svcb),
            (
                "csync",
                RData::CSYNC(CSYNC::new(1, false, false, types())),
                96 + 10 * 14,
            ),
            (
                "nsec",
                RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(Name::root(), types()))),
                32 + 96 + 10 * 14,
            ),
            (
                "nsec3",
                RData::DNSSEC(DNSSECRData::NSEC3(nsec3)),
                64 + 96 + 10 * 14,
            ),
        ] {
            assert_eq!(small_parts(&data), expected, "{what}");
        }
    }

    #[test]
    fn a_name_is_counted_once_it_no_longer_fits_inside_itself() {
        let of = |labels: &[usize]| {
            let labels: Vec<_> = labels.iter().map(|length| vec![b'x'; *length]).collect();
            Name::from_labels(labels).unwrap()
        };
        for (what, given, expected) in [
            ("short", of(&[1, 4]), 0),
            // `Name::len` leaves out the final zero byte.
            ("32 bytes", of(&[31]), 0),
            ("33 bytes", of(&[32]), 33 + ALLOCATION),
            ("24 labels", of(&[1; 24]), 48 + ALLOCATION),
            ("25 labels", of(&[1; 25]), 50 + ALLOCATION + 25 + ALLOCATION),
        ] {
            assert_eq!(name(&given), expected, "{what}: {} bytes", given.len());
        }
    }

    #[test]
    fn both_sections_the_question_and_the_overhead_are_counted() {
        let q = question("a.test.");
        let empty = weigh(&q, &Reply::empty(hickory_proto::op::ResponseCode::NoError));
        assert_eq!(empty as usize, ENTRY_OVERHEAD);
        let one = weigh(&q, &positive(1)) - empty;
        assert_eq!(one as usize, size_of::<Record>() + 4);
        let mut both = positive(1);
        both.authorities = both.answers.clone();
        assert_eq!(weigh(&q, &both) - empty, 2 * one);
        let long = question(&format!("{0}.{0}.test.", "x".repeat(60)));
        assert!(weigh(&long, &positive(1)) > weigh(&q, &positive(1)) + 120);
    }
}
