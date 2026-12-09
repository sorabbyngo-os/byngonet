# Sorabbyngo Device Identity Continent Mapping

This directory contains the pinned country-to-continent mapping used by
the Byngonet device identity specification.

## Files

- `continent-mapping.json`: normalized mapping of all 249 ISO 3166-1
  alpha-2 codes to Sorabbyngo continent markers.
- `manifest.json`: mapping version, source provenance, checksums,
  record counts, supplemental rules, and update policy.

## Continent markers

| Marker | Classification |
|---|---|
| `AF` | Africa |
| `AS` | Asia |
| `EU` | Europe |
| `NA` | Northern America, Central America, and the Caribbean |
| `SA` | South America |
| `OC` | Oceania |
| `AN` | Antarctica |

## Classification rules

The mapping uses the UN Statistics Division M49 English table:

- M49 region `002` maps to `AF`.
- M49 region `142` maps to `AS`.
- M49 region `150` maps to `EU`.
- M49 region `009` maps to `OC`.
- M49 intermediate region `005` maps to `SA`.
- M49 intermediate regions `013` and `029` map to `NA`.
- M49 sub-region `021` maps to `NA`.

The Americas are handled using intermediate-region classifications because
M49 groups Central America and the Caribbean within the broader
Latin America and the Caribbean sub-region.

Two explicit Sorabbyngo rules complete the mapping:

- `AQ` maps to `AN`. The M49 Antarctica record has no region or sub-region.
- `TW` maps to `AS`. Taiwan is absent from the audited M49 table but is
  present in the ISO 3166-1 reference dataset.

These explicit rules are Sorabbyngo mapping decisions. They are not
additional entries in the UN M49 source.

## Provenance and reproducibility

The authoritative source details and SHA-256 checksums are recorded in
`manifest.json`.

The UN M49 checksum identifies the entire downloaded HTML page, not
only the English table. The ISO reference dataset was used to validate
coverage and supply display names. It is not required at runtime.

Neither original source snapshot is bundled in this repository.
The filenames in `manifest.json` identify the original audit inputs;
they are not paths to files included in this repository. Independent
source verification requires obtaining matching source inputs and
checking their SHA-256 hashes against the manifest.

The UN M49 snapshot was retrieved at `2026-12-09T10:27:20Z`.
The source page did not provide an explicit release identifier in this
audit, so no release number is invented.

## Identity lifecycle and update policy

This mapping is classification data, not a cryptographic identity system.

A mapping update must not silently rewrite existing NodeIds. Any future
classification change requires an explicit, reviewed mapping version
and must follow the device identity transition rules.

Changing this dataset does not automatically rotate cryptographic keys,
transfer device membership, transfer permissions, or transfer trust.

Continent and country markers are not proof of physical location,
sovereignty, device ownership, identity, or authorization.

## Verification

A verifier should:

1. Validate the JSON schema and mapping version.
2. Confirm all 249 ISO alpha-2 codes occur exactly once.
3. Confirm every entry has exactly one supported continent marker.
4. Verify the mapping file SHA-256 against `manifest.json`.
5. Review supplemental rules and overrides explicitly.
6. Reject unsupported or ambiguous codes rather than guessing.
