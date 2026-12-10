# Contributing

First of all, thanks for contributing! This document provides some basic guidelines for contributing to this repository.

## Submitting Issues

- If you have a feature request, open a [GitHub issue](https://github.com/DataDog/datadog-ssis-extract/issues/new).
- If you found a bug, open a [GitHub issue](https://github.com/DataDog/datadog-ssis-extract/issues/new) with reproduction steps and environment details.

## Pull Requests

1. Fork the repository and create your branch from `main`.
2. Make your changes with clear commit messages.
3. Run the unit checks (`pwsh -NoProfile -File tests/unit.ps1`; they need no SQL Server) and try your change against
   an SSIS catalog.
4. Submit a pull request describing your changes and how you tried them (SQL Server and PowerShell versions).

## License

By contributing to this repository, you agree that your contributions will be licensed under the repository's [LICENSE](LICENSE) file.
