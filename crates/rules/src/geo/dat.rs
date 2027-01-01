//! `GeoSite.dat`: a v2ray protobuf list, read one category at a time.

use std::collections::HashMap;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::net::IpAddr;

use aho_corasick::AhoCorasick;
use concord_common::budget::{BudgetExceeded, check_slice_len};
use prost::Message as _;

use super::regexes::SiteRegexes;
use crate::domain_set::{DomainSet, DomainSetBuilder};

#[derive(Debug, thiserror::Error)]
pub enum DatError {
    #[error("failed to read bytes")]
    Read(#[source] io::Error),
    #[error("failed to read expected length of bytes")]
    ShortRead(#[source] io::Error),
    #[error("invalid geodata file")]
    Invalid,
    #[error("invalid geodata varint length")]
    InvalidVarint,
    #[error("code not found")]
    CodeNotFound,
    #[error("unsupported domain type {0}")]
    UnsupportedDomainType(i32),
    #[error("{0}")]
    Budget(
        #[source]
        #[from]
        BudgetExceeded,
    ),
    /// Carries nothing of the record's value, here or as a source: the file is remote, and this
    /// reaches logs and host events.
    #[error("{category} record {record}: invalid {field}: {reason}")]
    Record {
        category: String,
        record: usize,
        field: &'static str,
        reason: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MatchPolarity {
    Positive,
    Negated,
}

#[derive(Clone, PartialEq, prost::Message)]
struct Attribute {
    #[prost(string, tag = "1")]
    key: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct Domain {
    #[prost(int32, tag = "1")]
    kind: i32,
    #[prost(string, tag = "2")]
    value: String,
    #[prost(message, repeated, tag = "3")]
    attribute: Vec<Attribute>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct GeoSiteEntry {
    #[prost(string, tag = "1")]
    country_code: String,
    #[prost(message, repeated, tag = "2")]
    domain: Vec<Domain>,
}

const KIND_PLAIN: i32 = 0;
const KIND_REGEX: i32 = 1;
const KIND_DOMAIN: i32 = 2;
const KIND_FULL: i32 = 3;
const READ_BUFFER: usize = 16 * 1024;

/// Streams past the other categories and reads only the wanted one into memory.
pub(crate) fn load_site_file<R: Read + Seek>(
    file: R,
    code: &str,
    attrs: &[String],
    polarity: MatchPolarity,
    limit: u64,
) -> Result<SiteMatcher, DatError> {
    let mut acc = SiteAccumulator::new(attrs, polarity);
    for (index, domain) in read_entry(file, code, limit)?
        .domain
        .into_iter()
        .enumerate()
    {
        acc.push(code, index + 1, domain)?;
    }
    Ok(acc.finish())
}

/// Validates that `code` exists and its domain records decode within `limit`, without mapping or
/// loading the entire database onto the heap.
pub(crate) fn validate_site_reader<R: Read + Seek>(
    reader: R,
    code: &str,
    limit: u64,
) -> Result<(), DatError> {
    for domain in read_entry(reader, code, limit)?.domain {
        if !matches!(
            domain.kind,
            KIND_PLAIN | KIND_REGEX | KIND_DOMAIN | KIND_FULL
        ) {
            return Err(DatError::UnsupportedDomainType(domain.kind));
        }
    }
    Ok(())
}

fn read_entry<R: Read + Seek>(reader: R, code: &str, limit: u64) -> Result<GeoSiteEntry, DatError> {
    let mut reader = BufReader::with_capacity(READ_BUFFER, reader);
    let start = reader.stream_position().map_err(DatError::Read)?;
    let end = reader.seek(SeekFrom::End(0)).map_err(DatError::Read)?;
    let total = end.saturating_sub(start);
    if total > limit {
        return Err(DatError::Budget(BudgetExceeded {
            limit,
            attempted: total,
        }));
    }
    reader
        .seek(SeekFrom::Start(start))
        .map_err(DatError::Read)?;
    let wanted_code = code.to_lowercase();
    // Counted here: `stream_position` is a seek system call for every category passed over.
    let mut position = start;
    loop {
        let mut tag = [0u8; 1];
        match reader.read(&mut tag) {
            Ok(0) => return Err(DatError::CodeNotFound),
            Ok(_) => {}
            Err(err) => return Err(DatError::Read(err)),
        }
        if tag[0] != 10 {
            return Err(DatError::Invalid);
        }
        let (length, length_bytes) = read_varint(&mut reader)?;
        let entry_pos = position + 1 + length_bytes as u64;
        if length > end.saturating_sub(entry_pos) {
            return Err(DatError::Invalid);
        }
        position = entry_pos + length;
        let mut inner_tag = [0u8; 1];
        reader
            .read_exact(&mut inner_tag)
            .map_err(DatError::ShortRead)?;
        if inner_tag[0] != 10 {
            return Err(DatError::Invalid);
        }
        let (code_len, code_len_bytes) = read_varint(&mut reader)?;
        let prefix = 1u64
            .checked_add(code_len_bytes as u64)
            .and_then(|n| n.checked_add(code_len))
            .ok_or(DatError::Invalid)?;
        let rest = length.checked_sub(prefix).ok_or(DatError::Invalid)?;
        let mut name = vec![0u8; check_slice_len(code_len, limit)?];
        reader.read_exact(&mut name).map_err(DatError::ShortRead)?;
        if String::from_utf8_lossy(&name).to_lowercase() == wanted_code {
            reader
                .seek(SeekFrom::Start(entry_pos))
                .map_err(DatError::Read)?;
            let mut body = Vec::new();
            (&mut reader)
                .take(length)
                .read_to_end(&mut body)
                .map_err(DatError::ShortRead)?;
            // A prefix that ends between fields would decode as the whole category.
            if body.len() as u64 != length {
                return Err(DatError::ShortRead(io::ErrorKind::UnexpectedEof.into()));
            }
            return GeoSiteEntry::decode(body.as_slice()).map_err(|_| DatError::Invalid);
        }
        reader
            .seek_relative(i64::try_from(rest).map_err(|_| DatError::Invalid)?)
            .map_err(DatError::Read)?;
    }
}

fn read_varint<R: Read>(reader: &mut R) -> Result<(u64, usize), DatError> {
    let mut buf = [0u8; 10];
    for (idx, slot) in buf.iter_mut().enumerate() {
        reader
            .read_exact(std::slice::from_mut(slot))
            .map_err(DatError::ShortRead)?;
        if *slot < 0x80 {
            let mut read = buf.get(..=idx).unwrap_or_default();
            let value =
                prost::encoding::decode_varint(&mut read).map_err(|_| DatError::InvalidVarint)?;
            return Ok((value, idx + 1));
        }
    }
    Err(DatError::InvalidVarint)
}

#[cfg(test)]
fn write_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 128 {
        out.push((value & 0x7f) as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

struct SiteAccumulator<'a> {
    attrs: &'a [String],
    polarity: MatchPolarity,
    builder: DomainSetBuilder,
    plain: Vec<Box<str>>,
    regexes: SiteRegexes,
    count: usize,
}

impl<'a> SiteAccumulator<'a> {
    fn new(attrs: &'a [String], polarity: MatchPolarity) -> Self {
        SiteAccumulator {
            attrs,
            polarity,
            builder: DomainSetBuilder::new(),
            plain: Vec::new(),
            regexes: SiteRegexes::default(),
            count: 0,
        }
    }

    fn push(&mut self, category: &str, record: usize, domain: Domain) -> Result<(), DatError> {
        if !self.attrs.iter().all(|want| {
            domain
                .attribute
                .iter()
                .any(|have| have.key.to_lowercase() == *want)
        }) {
            return Ok(());
        }
        self.count += 1;
        let invalid = |field, reason| DatError::Record {
            category: category.to_owned(),
            record,
            field,
            reason,
        };
        match domain.kind {
            KIND_PLAIN => self.plain.push(domain.value.into_boxed_str()),
            KIND_REGEX => self.regexes.push(&domain.value).map_err(|err| {
                let reason = match err {
                    regex::Error::CompiledTooBig(limit) => {
                        format!("compiles to more than {limit} bytes")
                    }
                    _ => "syntax error".to_owned(),
                };
                invalid("Regex", reason)
            })?,
            KIND_DOMAIN => self
                .builder
                .insert(&["+.", &domain.value].concat())
                .map_err(|err| invalid("Domain", err.reason.to_string()))?,
            KIND_FULL => self
                .builder
                .insert(&domain.value)
                .map_err(|err| invalid("Full", err.reason.to_string()))?,
            other => return Err(DatError::UnsupportedDomainType(other)),
        }
        Ok(())
    }

    fn finish(self) -> SiteMatcher {
        let plain_index = (self.plain.len() > 8)
            .then(|| AhoCorasick::new(self.plain.iter().map(|p| p.as_bytes())).ok())
            .flatten();
        let plain_bytes = self.plain.capacity() * size_of::<Box<str>>()
            + self.plain.iter().map(|s| s.len()).sum::<usize>();
        SiteMatcher {
            plain_bytes,
            set: self.builder.build(),
            plain: self.plain,
            plain_index,
            regexes: self.regexes,
            count: self.count,
            polarity: self.polarity,
        }
    }
}

/// One category of `GeoSite.dat`, ready to match host names.
#[derive(Debug)]
pub struct SiteMatcher {
    plain_bytes: usize,
    set: Option<DomainSet>,
    plain: Vec<Box<str>>,
    plain_index: Option<AhoCorasick>,
    regexes: SiteRegexes,
    count: usize,
    polarity: MatchPolarity,
}

impl SiteMatcher {
    pub(super) fn heap_bytes(&self) -> usize {
        self.set.as_ref().map_or(0, DomainSet::heap_bytes)
            + self.plain_bytes
            + self
                .plain_index
                .as_ref()
                .map_or(0, AhoCorasick::memory_usage)
    }

    pub fn matches(&self, host: &str) -> bool {
        if host.is_empty() {
            return false;
        }
        match self.polarity {
            MatchPolarity::Positive => self.raw_match(host),
            MatchPolarity::Negated => !self.raw_match(host),
        }
    }

    fn raw_match(&self, host: &str) -> bool {
        if self.set.as_ref().is_some_and(|set| set.has(host)) {
            return true;
        }
        let plain = match &self.plain_index {
            Some(index) => index.is_match(host),
            None => self.plain.iter().any(|p| host.contains(&**p)),
        };
        plain || self.regexes.is_match(host)
    }

    pub fn count(&self) -> usize {
        self.count
    }
}

#[derive(Clone, PartialEq, prost::Message)]
struct Cidr {
    #[prost(bytes = "vec", tag = "1")]
    ip: Vec<u8>,
    #[prost(uint32, tag = "2")]
    prefix: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
struct GeoIpEntry {
    #[prost(string, tag = "1")]
    country_code: String,
    #[prost(message, repeated, tag = "2")]
    cidr: Vec<Cidr>,
    #[prost(bool, tag = "3")]
    inverse_match: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
struct GeoIpList {
    #[prost(message, repeated, tag = "1")]
    entry: Vec<GeoIpEntry>,
}

/// `GeoIP.dat` (the v2ray format mihomo reads under `geodata-mode`), held as
/// sorted address ranges per code. Concord consults it only when no mmdb is
/// loaded, so a profile carrying just the `.dat` file still matches `GEOIP`.
#[derive(Debug, Default)]
pub(crate) struct IpDat {
    // Per code: inverse_match, then (first, last) ranges per family, kept apart
    // so an IPv6 address in ::/96 never matches an IPv4 range or the reverse.
    ranges: HashMap<String, (bool, Vec<(u128, u128)>, Vec<(u128, u128)>)>,
}

impl IpDat {
    pub(crate) fn load<R: Read>(mut reader: R, limit: u64) -> Result<IpDat, DatError> {
        let mut bytes = Vec::new();
        reader
            .by_ref()
            .take(limit.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(DatError::Read)?;
        if bytes.len() as u64 > limit {
            return Err(DatError::Budget(BudgetExceeded {
                limit,
                attempted: bytes.len() as u64,
            }));
        }
        let list = GeoIpList::decode(bytes.as_slice()).map_err(|_| DatError::Invalid)?;
        let mut dat = IpDat::default();
        for entry in list.entry {
            let code = entry.country_code.to_lowercase();
            if code.is_empty() {
                return Err(DatError::Invalid);
            }
            let slot =
                dat.ranges
                    .entry(code)
                    .or_insert((entry.inverse_match, Vec::new(), Vec::new()));
            slot.0 |= entry.inverse_match;
            for cidr in entry.cidr {
                let (v6, range) = cidr_range(&cidr)?;
                if v6 {
                    slot.2.push(range);
                } else {
                    slot.1.push(range);
                }
            }
        }
        for (_, v4, v6) in dat.ranges.values_mut() {
            for ranges in [v4, v6] {
                ranges.sort_unstable();
                let mut merged: Vec<(u128, u128)> = Vec::with_capacity(ranges.len());
                for &(first, last) in ranges.iter() {
                    match merged.last_mut() {
                        Some((_, end)) if first <= end.saturating_add(1) => {
                            *end = (*end).max(last);
                        }
                        _ => merged.push((first, last)),
                    }
                }
                *ranges = merged;
            }
        }
        Ok(dat)
    }

    fn contains(ranges: &[(u128, u128)], value: u128) -> bool {
        let at = ranges.partition_point(|(first, _)| *first <= value);
        at > 0 && value <= ranges[at - 1].1
    }

    fn matches(slot: &(bool, Vec<(u128, u128)>, Vec<(u128, u128)>), ip: IpAddr) -> bool {
        let (inverse, v4, v6) = slot;
        let hit = match ip {
            IpAddr::V4(addr) => Self::contains(v4, u128::from(u32::from(addr))),
            IpAddr::V6(addr) => Self::contains(v6, u128::from(addr)),
        };
        hit != *inverse
    }

    pub(crate) fn has_country(&self, ip: IpAddr, country: &str) -> bool {
        self.ranges
            .get(country)
            .is_some_and(|slot| Self::matches(slot, ip))
    }

    pub(crate) fn country_codes(&self, ip: IpAddr) -> Vec<String> {
        let mut codes: Vec<String> = self
            .ranges
            .iter()
            .filter(|(_, slot)| Self::matches(slot, ip))
            .map(|(code, _)| code.clone())
            .collect();
        codes.sort();
        codes
    }
}

fn cidr_range(cidr: &Cidr) -> Result<(bool, (u128, u128)), DatError> {
    let (v6, value, bits) = match cidr.ip.len() {
        4 => (
            false,
            u128::from(u32::from_be_bytes(cidr.ip[..4].try_into().unwrap())),
            32,
        ),
        16 => (
            true,
            u128::from_be_bytes(cidr.ip[..16].try_into().unwrap()),
            128,
        ),
        _ => return Err(DatError::Invalid),
    };
    if cidr.prefix > bits {
        return Err(DatError::Invalid);
    }
    let host = bits - cidr.prefix;
    let first = if host == 128 {
        0
    } else {
        value >> host << host
    };
    let last = if host == 128 {
        u128::MAX
    } else {
        first | ((1u128 << host) - 1)
    };
    Ok((v6, (first, last)))
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    pub(crate) fn site(code: &str, domains: &[(i32, &str, &[&str])]) -> Vec<u8> {
        let entry = GeoSiteEntry {
            country_code: code.to_uppercase(),
            domain: domains
                .iter()
                .map(|(kind, value, attrs)| Domain {
                    kind: *kind,
                    value: (*value).to_string(),
                    attribute: attrs
                        .iter()
                        .map(|key| Attribute {
                            key: (*key).to_string(),
                        })
                        .collect(),
                })
                .collect(),
        };
        let body = entry.encode_to_vec();
        let mut out = vec![10];
        write_varint(&mut out, body.len() as u64);
        out.extend_from_slice(&body);
        out
    }

    pub(crate) fn ip(code: &str, cidrs: &[(&[u8], u32)], inverse: bool) -> Vec<u8> {
        let entry = GeoIpEntry {
            country_code: code.to_uppercase(),
            cidr: cidrs
                .iter()
                .map(|(ip, prefix)| Cidr {
                    ip: ip.to_vec(),
                    prefix: *prefix,
                })
                .collect(),
            inverse_match: inverse,
        };
        let body = entry.encode_to_vec();
        let mut out = vec![10];
        write_varint(&mut out, body.len() as u64);
        out.extend_from_slice(&body);
        out
    }

    pub(crate) fn regexes_by_category(mut database: &[u8]) -> Vec<(String, Vec<String>)> {
        let mut categories = Vec::new();
        while let Some((&tag, mut rest)) = database.split_first() {
            assert_eq!(tag, 10);
            let (length, _) = read_varint(&mut rest).unwrap();
            let (body, next) = rest.split_at(usize::try_from(length).unwrap());
            database = next;
            let entry = GeoSiteEntry::decode(body).unwrap();
            let patterns: Vec<String> = entry
                .domain
                .into_iter()
                .filter(|domain| domain.kind == KIND_REGEX)
                .map(|domain| domain.value)
                .collect();
            if !patterns.is_empty() {
                categories.push((entry.country_code, patterns));
            }
        }
        categories
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::Cursor;

    use super::testing::site;
    use super::*;

    #[test]
    fn a_category_cut_short_after_it_was_measured_is_an_error() {
        struct Shrunk(Cursor<Vec<u8>>, u64);
        impl Read for Shrunk {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.0.read(buf)
            }
        }
        impl Seek for Shrunk {
            fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
                match to {
                    SeekFrom::End(0) => Ok(self.1),
                    to => self.0.seek(to),
                }
            }
        }
        let mut data = site("cn", &[(KIND_FULL, "a.cn", &[]), (KIND_FULL, "b.cn", &[])]);
        let measured = data.len() as u64;
        // The second domain's field: tag, length, type and value.
        data.truncate(data.len() - 10);
        let result = validate_site_reader(Shrunk(Cursor::new(data), measured), "cn", 4096);
        assert!(matches!(result, Err(DatError::ShortRead(_))), "{result:?}");
    }

    #[test]
    fn a_record_that_cannot_be_built_is_named_without_its_value() {
        for (kind, field, value, reason) in [
            (KIND_REGEX, "Regex", "hunter2(", "syntax error"),
            (
                KIND_DOMAIN,
                "Domain",
                "hunter2.",
                "trailing dot is not allowed",
            ),
            (KIND_FULL, "Full", "hunter2.", "trailing dot is not allowed"),
        ] {
            let domain = Domain {
                kind,
                value: value.to_owned(),
                attribute: Vec::new(),
            };
            let err = SiteAccumulator::new(&[], MatchPolarity::Positive)
                .push("cn", 3, domain)
                .unwrap_err();
            assert_eq!(
                err.to_string(),
                format!("cn record 3: invalid {field}: {reason}")
            );
            assert!(!format!("{err:?}").contains("hunter2"), "{err:?}");
            assert!(std::error::Error::source(&err).is_none());
        }
    }

    #[test]
    fn load_site_streams_past_other_categories_and_enforces_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("GeoSite.dat");
        let mut data = site("cn", &[(KIND_DOMAIN, "baidu.com", &[])]);
        data.extend(site("google", &[(KIND_FULL, "www.google.com", &[])]));
        data.extend(site("ads", &[(KIND_PLAIN, "adservice", &["ads"])]));
        std::fs::write(&path, &data).unwrap();
        let matcher = load_site_file(
            File::open(&path).unwrap(),
            "GOOGLE",
            &[],
            MatchPolarity::Positive,
            4096,
        )
        .unwrap();
        assert_eq!(matcher.count(), 1);
        assert!(matcher.matches("www.google.com") && !matcher.matches("a.www.google.com"));
        assert!(matches!(
            load_site_file(
                File::open(&path).unwrap(),
                "nope",
                &[],
                MatchPolarity::Positive,
                4096,
            ),
            Err(DatError::CodeNotFound)
        ));
        let load_err = load_site_file(
            File::open(&path).unwrap(),
            "cn",
            &[],
            MatchPolarity::Positive,
            8,
        )
        .unwrap_err();
        assert!(
            matches!(load_err, DatError::Budget(BudgetExceeded { limit: 8, .. })),
            "{load_err}"
        );
        let err = validate_site_reader(File::open(&path).unwrap(), "cn", 8).unwrap_err();
        assert!(
            matches!(err, DatError::Budget(BudgetExceeded { limit: 8, .. })),
            "{err}"
        );
        validate_site_reader(File::open(&path).unwrap(), "cn", 4096).unwrap();
    }

    #[test]
    fn site_matcher_group_semantics_via_streaming_loader() {
        let bytes = site(
            "x",
            &[
                (KIND_DOMAIN, "baidu.com", &[]),
                (KIND_FULL, "exact.example", &[]),
                (KIND_PLAIN, "adservice", &[]),
                (KIND_REGEX, r"^ad[0-9]+\.net$", &[]),
            ],
        );
        let matcher =
            load_site_file(Cursor::new(&bytes), "x", &[], MatchPolarity::Positive, 4096).unwrap();
        assert!(matcher.matches("baidu.com") && matcher.matches("www.baidu.com"));
        assert!(matcher.matches("exact.example") && !matcher.matches("a.exact.example"));
        assert!(matcher.matches("my-adservice-1.org"));
        assert!(matcher.matches("ad42.net") && !matcher.matches("bad42.net"));
        assert!(!matcher.matches("") && !matcher.matches("google.com"));
        let negated =
            load_site_file(Cursor::new(&bytes), "x", &[], MatchPolarity::Negated, 4096).unwrap();
        assert!(negated.matches("google.com") && !negated.matches("baidu.com"));
        assert!(!negated.matches(""));
    }

    #[test]
    fn attributes_filter_the_category_via_streaming_loader() {
        let bytes = site(
            "x",
            &[
                (KIND_DOMAIN, "a.com", &["ads"]),
                (KIND_DOMAIN, "b.com", &["cn"]),
                (KIND_DOMAIN, "c.com", &["ads", "cn"]),
            ],
        );
        let matcher = load_site_file(
            Cursor::new(&bytes),
            "x",
            &["ads".to_string(), "cn".to_string()],
            MatchPolarity::Positive,
            4096,
        )
        .unwrap();
        assert!(matcher.matches("c.com") && !matcher.matches("a.com") && !matcher.matches("b.com"));
        assert_eq!(matcher.count(), 1);
    }

    #[test]
    fn find_entry_rejects_lengths_past_stream_end() {
        let mut oversized_entry = vec![10];
        write_varint(&mut oversized_entry, 1 << 40);
        oversized_entry.extend_from_slice(&[10, 2, b'c', b'n']);
        assert!(matches!(
            validate_site_reader(Cursor::new(oversized_entry), "cn", 4096),
            Err(DatError::Invalid)
        ));

        let mut oversized_code = vec![10, 4, 10];
        write_varint(&mut oversized_code, 999);
        oversized_code.extend_from_slice(b"cn");
        assert!(matches!(
            validate_site_reader(Cursor::new(oversized_code), "cn", 4096),
            Err(DatError::Invalid)
        ));
    }
}
