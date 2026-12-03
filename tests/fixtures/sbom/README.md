# SBOM samples

- `trivy-debian.cdx.json`: components cut from a CycloneDX BOM in the test data
  of Trivy (https://github.com/aquasecurity/trivy,
  `integration/testdata/fluentd-multiple-lockfiles.cdx.json.golden`,
  Apache-2.0). Only the list of components was shortened; the components are
  unchanged.
- `syft-style.cdx.json`: written for this repository. The layout of the
  components (properties, `bom-ref`, the `operating-system` component, a
  component with a string that is not a package URL) follows the golden file
  `syft/format/cyclonedxjson/testdata/snapshot/TestCycloneDxImageEncoder.golden`
  of Syft (https://github.com/anchore/syft, Apache-2.0); the package URLs
  follow the code that builds them in Syft (`syft/pkg/cataloger/debian`,
  `alpine`, `redhat`). It is not the output of a Syft run.
