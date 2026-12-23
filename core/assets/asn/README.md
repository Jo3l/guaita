# ASN classification data

`hosting_asns.csv` is a vendored copy of
[bad-asn-list](https://github.com/brianhama/bad-asn-list) (MIT, see `hosting_asns.LICENSE`), the
community catalogue of hosting, datacenter and VPN autonomous systems. `core/src/asn.rs` embeds it
with `include_str!` and classifies ASNs at lookup/aggregate time as `hosting` or `other`; `other`
means unclassified, not residential.

The data is ~24 KiB and lives in the binary on purpose: no download, no file in `/data`, no
extra image layer. Refresh it by copying the upstream `bad-asn-list.csv` over this file (the
header and malformed rows are ignored; duplicate ASNs collapse to one entry).
