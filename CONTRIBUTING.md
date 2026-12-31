# Contributing

Thanks for your interest in improving sevenzip. Bug reports, fixes and new
features are all welcome.

## Reporting bugs and requesting features

Please open an [issue](https://github.com/bodgit/sevenzip/issues). For a bug,
include the version of sevenzip and Go you're using, what you expected to
happen and what happened instead. If an archive triggers it, attach the archive
or describe how it was created, such as the tool and command used.

Please don't report security vulnerabilities as issues. See
[SECURITY.md](SECURITY.md) instead.

## Pull requests

1. Fork the repository and create a branch from `main`.
2. Make your change, keeping it focused on one thing.
3. Add tests, see below.
4. Make sure the tests and linters pass, see below.
5. Open a pull request against `main`, describing the problem and how the
   change fixes it.

### Commit messages and pull request titles

This project uses [Conventional Commits](https://www.conventionalcommits.org/),
which [release-please](https://github.com/googleapis/release-please) uses to
work out the next version and write the release notes. Pull requests are
squash-merged, so the pull request title becomes the commit title on `main`,
and CI checks that it follows the format. For example:

- `fix: return EOF from the Delta filter`
- `feat: add support for a new compression method`
- `docs: explain extracting untrusted archives`

Use `fix` for a bug fix and `feat` for a new feature, as these appear in the
release notes. Other types such as `docs`, `test`, `refactor`, `perf`, `ci` and
`chore` don't trigger a release on their own.

### Tests

Changes should include tests:

- A bug fix should include a test that fails without the fix and passes with
  it.
- A new feature should include tests that cover it.

Tests can build small archives in code, as many of the tests in
`types_internal_test.go` do, or use an archive added to `testdata/`. Keep any
archive in `testdata/` as small as possible and say how it was created in the
pull request.

Run the tests with:

```shell
go test ./...
```

### Linting

The code is checked with [golangci-lint](https://golangci-lint.run/), using
the configuration in `.golangci.yaml`. CI uses the version pinned in
`.pre-commit-config.yaml` and checks the whole tree, so run the same version
before you push, for example:

```shell
go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0 run ./...
```

There's also a [pre-commit](https://pre-commit.com/) configuration. Installing
its hooks with `pre-commit install -t pre-commit -t commit-msg` checks commit
messages, whitespace and secrets with
[gitleaks](https://github.com/gitleaks/gitleaks), and lints your changes as you
commit. Its lint check only reports new problems, so still run golangci-lint
over the whole tree as above.

## Licence

By contributing, you agree that your contributions will be licensed under the
same [licence](LICENSE) as the project.
