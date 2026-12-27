Schema copies used for offline report validation in the test suite:

- `cyclonedx-bom-1.7.schema.json` — CycloneDX 1.7 JSON schema from the official CycloneDX specification repository: https://github.com/CycloneDX/specification/blob/master/schema/bom-1.7.schema.json
- `sarif-2.1.0.schema.json` — OASIS SARIF 2.1.0 Errata 01 JSON schema: https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json
- `spdx-2.3.schema.json` — SPDX 2.3 JSON schema from the official SPDX specification repository: https://github.com/spdx/spdx-spec/blob/v2.3/schemas/spdx-schema.json

They are checked into the test tree so validation does not need network access.
