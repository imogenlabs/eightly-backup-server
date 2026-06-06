# Contributing to Eight.ly Backup Server

Thanks for your interest. EBS is open source under the **GNU Affero General Public
License v3.0** (see [LICENSE](LICENSE)).

## Contributor License Agreement (required)

EBS is maintained by Imogen Labs, which retains copyright so it can keep the
project sustainable (including offering it under additional terms to commercial
customers). Because of that, **every external contribution must be made under the
Contributor License Agreement in [CLA.md](CLA.md)**.

By opening a pull request you confirm that:

1. You have read and agree to [CLA.md](CLA.md).
2. You wrote the contribution (or have the right to submit it) and grant Imogen
   Labs the licenses described there.
3. Your commits are signed off (`git commit -s`), certifying the
   [Developer Certificate of Origin](https://developercertificate.org/).

Maintainers will not merge an external contribution until the CLA is agreed.
(Automated CLA checking via cla-assistant can be enabled later; until then this is
confirmed in the PR.)

## Development

See [README.md](README.md) for build and run. Run `go vet ./...` and `go test ./...`
before opening a PR; keep the frontend (`web/ebs-dashboard`) building.
