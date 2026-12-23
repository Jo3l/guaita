// SPDX-License-Identifier: GPL-3.0-only
//! Classification of autonomous systems into hosting/datacenter networks and everything else.
//!
//! The list is the MIT-licensed [bad-asn-list](https://github.com/brianhama/bad-asn-list),
//! vendored under `assets/asn/` and embedded in the binary (~24 KiB). It is applied at lookup and
//! aggregate time, so replacing the CSV applies retroactively; an ASN that is not on the list is
//! `other`, which means unclassified, not residential.

use std::collections::HashSet;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

const HOSTING_CSV: &str = include_str!("../assets/asn/hosting_asns.csv");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AsnClass {
    Hosting,
    Other,
}

impl AsnClass {
    pub fn as_str(self) -> &'static str {
        match self {
            AsnClass::Hosting => "hosting",
            AsnClass::Other => "other",
        }
    }
}

fn hosting_set() -> &'static HashSet<u32> {
    static SET: OnceLock<HashSet<u32>> = OnceLock::new();
    SET.get_or_init(|| parse_hosting_csv(HOSTING_CSV))
}

/// First column of the CSV, deduplicated: the header and malformed rows are ignored.
fn parse_hosting_csv(raw: &str) -> HashSet<u32> {
    let mut set = HashSet::new();
    for line in raw.lines() {
        let Some(first) = line.split(',').next() else {
            continue;
        };
        let cell = first.trim().trim_matches('"').trim();
        if let Ok(asn) = cell.parse::<u32>()
            && asn > 0
        {
            set.insert(asn);
        }
    }
    set
}

pub fn classify(asn: Option<u32>) -> Option<AsnClass> {
    let asn = asn?;
    Some(if hosting_set().contains(&asn) {
        AsnClass::Hosting
    } else {
        AsnClass::Other
    })
}

/// Serialised label for the API: `hosting`, `other`, or empty when there is no ASN.
pub fn classify_label(asn: Option<u32>) -> String {
    classify(asn)
        .map(|class| class.as_str().to_string())
        .unwrap_or_default()
}

/// Number of distinct hosting ASNs in the embedded list, for Settings/About.
pub fn hosting_count() -> usize {
    hosting_set().len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_hosting_and_unknown_asns_are_classified() {
        assert_eq!(classify(Some(16509)), Some(AsnClass::Hosting)); // Amazon
        assert_eq!(classify(Some(15169)), Some(AsnClass::Hosting)); // Google
        assert_eq!(classify(Some(64512)), Some(AsnClass::Other)); // private / unlisted
        assert_eq!(classify(None), None);
        assert_eq!(classify_label(None), "");
        assert_eq!(classify_label(Some(16509)), "hosting");
    }

    #[test]
    fn the_vendored_list_is_sized_and_parsed() {
        assert!(hosting_count() > 500, "{}", hosting_count());
        let parsed = parse_hosting_csv(
            "ASN,Entity\n\"16509\",\"Amazon\"\nbad,row\n1221,Telstra\n16509,Duplicate",
        );
        assert!(parsed.contains(&16509));
        assert!(parsed.contains(&1221));
        assert_eq!(parsed.len(), 2);
    }
}
