# Security Policy

## Supported versions

Only the latest release receives security fixes.

## Reporting a vulnerability

Please report vulnerabilities privately using [GitHub's private vulnerability reporting](https://github.com/bodgit/sevenzip/security/advisories/new) rather than opening a public issue or pull request.

Include the version or commit you tested, a description of the problem and, ideally, a small archive or a program that reproduces it.

Once a fix is released, the advisory is published and everyone who reported the problem is credited, unless they would rather not be.

## Scope

This package reads archives that may come from untrusted sources, so the following are treated as vulnerabilities:

* A malformed archive that makes the package panic, hang, or crash the process instead of returning an error.
* A malformed archive that makes the package use memory or CPU out of all proportion to the size of the archive, while opening it or reading its contents.
* Reading or returning data from outside the archive.

The following are the responsibility of the application using the package and are not treated as vulnerabilities in it:

* The total amount of data an archive decompresses to. An archive that declares a large uncompressed size can legitimately expand to that size, so limit how much you extract, for example by checking `FileHeader.UncompressedSize` before calling `File.Open()`.
* Where extracted files are written. `FileHeader.Name` is the name exactly as stored in the archive and can contain `..` or an absolute path.
* The number of files in an archive.

The [README](README.md#extracting-untrusted-archives) has an example of extracting an archive with these limits in place.
