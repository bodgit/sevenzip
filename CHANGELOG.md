# Changelog

## [1.6.13](https://github.com/bodgit/sevenzip/compare/v1.6.12...v1.6.13) (2027-01-02)


### Bug Fixes

* remove a test archive flagged by a virus scanner ([#556](https://github.com/bodgit/sevenzip/issues/556)) ([b9cb0f5](https://github.com/bodgit/sevenzip/commit/b9cb0f57b2ffff826a9d6a6d07f3495f51d4abe3)), closes [#518](https://github.com/bodgit/sevenzip/issues/518)

## [1.6.12](https://github.com/bodgit/sevenzip/compare/v1.6.11...v1.6.12) (2027-01-02)


### Bug Fixes

* limit the PPMd memory size ([2ed69ef](https://github.com/bodgit/sevenzip/commit/2ed69ef4c7026a61fbe867f8c18592df7848faa0))
* stop Zstandard decoders before pooling them ([2ed69ef](https://github.com/bodgit/sevenzip/commit/2ed69ef4c7026a61fbe867f8c18592df7848faa0))

## [1.6.11](https://github.com/bodgit/sevenzip/compare/v1.6.10...v1.6.11) (2027-01-01)


### Bug Fixes

* keep "." and ".." entries out of the fs.FS root listing ([#552](https://github.com/bodgit/sevenzip/issues/552)) ([b685a1f](https://github.com/bodgit/sevenzip/commit/b685a1f94c6fa8e0fc6a3790ea74d6c7df5c6a16))

## [1.6.10](https://github.com/bodgit/sevenzip/compare/v1.6.9...v1.6.10) (2026-12-31)


### Bug Fixes

* find the folder of each file without rescanning the folders ([#549](https://github.com/bodgit/sevenzip/issues/549)) ([6dcef46](https://github.com/bodgit/sevenzip/commit/6dcef4655480d9c8cca341fbd6ce2a9a97332350))

## [1.6.9](https://github.com/bodgit/sevenzip/compare/v1.6.8...v1.6.9) (2026-12-31)


### Bug Fixes

* recognize directories in archives without attributes ([#547](https://github.com/bodgit/sevenzip/issues/547)) ([173e458](https://github.com/bodgit/sevenzip/commit/173e4582a941f12f7916ce56f401d7b6ce354ffd))
* treat entries without a stream as directories ([173e458](https://github.com/bodgit/sevenzip/commit/173e4582a941f12f7916ce56f401d7b6ce354ffd))

## [1.6.8](https://github.com/bodgit/sevenzip/compare/v1.6.7...v1.6.8) (2026-12-30)


### Bug Fixes

* match 7-Zip's substream CRC count when folder CRCs are defined ([#539](https://github.com/bodgit/sevenzip/issues/539)) ([bca70f2](https://github.com/bodgit/sevenzip/commit/bca70f28a0c99386e36336b3061dd07dbce618cd))

## [1.6.7](https://github.com/bodgit/sevenzip/compare/v1.6.6...v1.6.7) (2026-12-26)


### Bug Fixes

* **brotli:** read all frames of a stream ([#541](https://github.com/bodgit/sevenzip/issues/541)) ([20442d3](https://github.com/bodgit/sevenzip/commit/20442d3561f62c1a8758532605d3b440dce716e5))

## [1.6.6](https://github.com/bodgit/sevenzip/compare/v1.6.5...v1.6.6) (2026-12-26)


### Bug Fixes

* **aes7z:** don't corrupt coder properties when deriving key ([#492](https://github.com/bodgit/sevenzip/issues/492)) ([8646b57](https://github.com/bodgit/sevenzip/commit/8646b57708f56f422b0621980b140e4aa553ab48)), closes [#489](https://github.com/bodgit/sevenzip/issues/489)
* bound header allocations by the data read ([dd7fcbd](https://github.com/bodgit/sevenzip/commit/dd7fcbdb08bf485db029cce78f35f3d11d405478))
* check pack streams lie within the archive ([dd7fcbd](https://github.com/bodgit/sevenzip/commit/dd7fcbdb08bf485db029cce78f35f3d11d405478))
* close pooled readers instead of leaking them ([#500](https://github.com/bodgit/sevenzip/issues/500)) ([06850d6](https://github.com/bodgit/sevenzip/commit/06850d6ba5efd81cae8e13fb2323427d474b5d7c))
* **delta:** compute the distance in int, not byte ([#488](https://github.com/bodgit/sevenzip/issues/488)) ([7022531](https://github.com/bodgit/sevenzip/commit/7022531b805060941d0b2e2a027c8ab198697629))
* **deps:** update go4.org digest to ed6929a ([#515](https://github.com/bodgit/sevenzip/issues/515)) ([954d102](https://github.com/bodgit/sevenzip/commit/954d102692ede8f739d54045fdc702081bc1cf87))
* **deps:** update module github.com/andybalholm/brotli to v1.2.6 ([#487](https://github.com/bodgit/sevenzip/issues/487)) ([6b58477](https://github.com/bodgit/sevenzip/commit/6b584777863d43dce88708fa3f9d92b5f9dba6c8))
* **deps:** update module github.com/andybalholm/brotli to v1.3.0 ([#516](https://github.com/bodgit/sevenzip/issues/516)) ([bfdfe09](https://github.com/bodgit/sevenzip/commit/bfdfe0911436bc3b3a832fb3f9e1ce09fa5c9e2c))
* **deps:** update module github.com/klauspost/compress to v1.20.1 ([#495](https://github.com/bodgit/sevenzip/issues/495)) ([504ac9d](https://github.com/bodgit/sevenzip/commit/504ac9db87266974ee4a86a7ee45c9f488b2039a))
* **deps:** update module github.com/klauspost/compress to v1.20.2 [security] ([#526](https://github.com/bodgit/sevenzip/issues/526)) ([89ccbf8](https://github.com/bodgit/sevenzip/commit/89ccbf88ce5caadbb6d9a41bfe1b201cfc7242e3))
* **deps:** update module github.com/klauspost/compress to v1.21.0 ([#512](https://github.com/bodgit/sevenzip/issues/512)) ([813eb02](https://github.com/bodgit/sevenzip/commit/813eb0223b347fa8f54dbc44b0a292057d22e46d))
* **deps:** update module github.com/pierrec/lz4/v4 to v4.1.33 ([#483](https://github.com/bodgit/sevenzip/issues/483)) ([4e7fae1](https://github.com/bodgit/sevenzip/commit/4e7fae118c41af006be2fbc636e725791260a076))
* **deps:** update module github.com/pierrec/lz4/v4 to v4.1.35 ([#527](https://github.com/bodgit/sevenzip/issues/527)) ([0fc8137](https://github.com/bodgit/sevenzip/commit/0fc8137fe624f130daa3dd4196e9e9df8e1d598b))
* **deps:** update module github.com/pierrec/lz4/v4 to v4.2.0 ([#533](https://github.com/bodgit/sevenzip/issues/533)) ([bd20c47](https://github.com/bodgit/sevenzip/commit/bd20c471272b669e958eb83b99a4c8d25e18c4e2))
* **deps:** update module github.com/spf13/afero to v1.16.1 ([#529](https://github.com/bodgit/sevenzip/issues/529)) ([8eac61e](https://github.com/bodgit/sevenzip/commit/8eac61e37c9a804ebd4bbeceb439728f7495cc10))
* **deps:** update module github.com/stretchr/testify to v1.12.1 ([#485](https://github.com/bodgit/sevenzip/issues/485)) ([ef03921](https://github.com/bodgit/sevenzip/commit/ef039218056cb878d2baf6bb67a7c038bbee3ea5))
* **deps:** update module github.com/ulikunitz/xz to v0.5.17 ([#481](https://github.com/bodgit/sevenzip/issues/481)) ([dc355fe](https://github.com/bodgit/sevenzip/commit/dc355fec09d5e4685efb43602813b60fe1e88743))
* **deps:** update module github.com/ulikunitz/xz to v0.5.18 ([#528](https://github.com/bodgit/sevenzip/issues/528)) ([a6bb0b5](https://github.com/bodgit/sevenzip/commit/a6bb0b5b1daeedeacc030db8f096fb323bb452e0))
* **deps:** update module golang.org/x/text to v0.42.0 ([#484](https://github.com/bodgit/sevenzip/issues/484)) ([a671211](https://github.com/bodgit/sevenzip/commit/a6712110ff3e87b7cb5d443098368a3af1a7fe29))
* **deps:** update module golang.org/x/text to v0.43.0 ([#509](https://github.com/bodgit/sevenzip/issues/509)) ([51ab032](https://github.com/bodgit/sevenzip/commit/51ab0325477099a742bad5e73ac60a03bb8ec301))
* **deps:** update module golang.org/x/text to v0.45.0 ([#521](https://github.com/bodgit/sevenzip/issues/521)) ([3d501c3](https://github.com/bodgit/sevenzip/commit/3d501c328be37f7e2c072ea66fc72570abcc9bb0))
* don't panic opening empty files via fs.FS ([#494](https://github.com/bodgit/sevenzip/issues/494)) ([52d4702](https://github.com/bodgit/sevenzip/commit/52d47029766a5af7354fb7ca553db78a0259116b))
* enforce the declared length of file properties ([#505](https://github.com/bodgit/sevenzip/issues/505)) ([2aa341f](https://github.com/bodgit/sevenzip/commit/2aa341f2a2996bd2095e2fad5139f26917e7238d))
* fail reads that end before the declared entry size ([#490](https://github.com/bodgit/sevenzip/issues/490)) ([c70203a](https://github.com/bodgit/sevenzip/commit/c70203a031247229f0b8e0e5a8856cc1ddbb0d7d))
* handle short reads of coder id and properties ([#499](https://github.com/bodgit/sevenzip/issues/499)) ([01afc7b](https://github.com/bodgit/sevenzip/commit/01afc7b541ead0feba8166bc9beabf44f860ee4a))
* limit the decoded size of an encoded header ([dd7fcbd](https://github.com/bodgit/sevenzip/commit/dd7fcbdb08bf485db029cce78f35f3d11d405478))
* limit the number of files, folders and streams ([dd7fcbd](https://github.com/bodgit/sevenzip/commit/dd7fcbdb08bf485db029cce78f35f3d11d405478))
* limit the size of coder properties ([dd7fcbd](https://github.com/bodgit/sevenzip/commit/dd7fcbdb08bf485db029cce78f35f3d11d405478))
* normalize file metadata names for backslash paths ([#510](https://github.com/bodgit/sevenzip/issues/510)) ([bc7ebbd](https://github.com/bodgit/sevenzip/commit/bc7ebbd2043c386e3bab1bd04a64a62062890fc4))
* reject substream sizes larger than their folder ([#503](https://github.com/bodgit/sevenzip/issues/503)) ([d5ef572](https://github.com/bodgit/sevenzip/commit/d5ef57219996f5482c17df0ddaaeda675362f8e0))
* return an error when the ppmd decoder panics on corrupt data ([#522](https://github.com/bodgit/sevenzip/issues/522)) ([7233b78](https://github.com/bodgit/sevenzip/commit/7233b788dd77112c01a4c0b0c94133eecead9b66))
* return EOF from the Delta filter ([dd7fcbd](https://github.com/bodgit/sevenzip/commit/dd7fcbdb08bf485db029cce78f35f3d11d405478))
* skip unknown file and archive properties ([#501](https://github.com/bodgit/sevenzip/issues/501)) ([3772d7a](https://github.com/bodgit/sevenzip/commit/3772d7a7bd60efe36803cc7659f5a90168a184d1))
* use the unbound output for a folder's file size ([#504](https://github.com/bodgit/sevenzip/issues/504)) ([e793b75](https://github.com/bodgit/sevenzip/commit/e793b7560cca8ddd1db1d2b4ca0543ae818d2e74))
* validate file and stream counts in header ([#497](https://github.com/bodgit/sevenzip/issues/497)) ([8dccb92](https://github.com/bodgit/sevenzip/commit/8dccb92519895456e894d9bc2dbeff50cceeeaa3)), closes [#491](https://github.com/bodgit/sevenzip/issues/491)
* validate pack streams and folder indices in header ([#498](https://github.com/bodgit/sevenzip/issues/498)) ([4241874](https://github.com/bodgit/sevenzip/commit/4241874099e0b404a5dbcc28e81702924da88449))


### Performance Improvements

* avoid holding each file header twice when reading ([dd7fcbd](https://github.com/bodgit/sevenzip/commit/dd7fcbdb08bf485db029cce78f35f3d11d405478))

## [1.6.5](https://github.com/bodgit/sevenzip/compare/v1.6.4...v1.6.5) (2026-07-10)


### Bug Fixes

* **deps:** update module github.com/andybalholm/brotli to v1.2.2 ([#473](https://github.com/bodgit/sevenzip/issues/473)) ([0ba424c](https://github.com/bodgit/sevenzip/commit/0ba424c48ac35922e6a6c2639b62ca2e49613864))
* **deps:** update module github.com/klauspost/compress to v1.19.0 ([#474](https://github.com/bodgit/sevenzip/issues/474)) ([9dddc71](https://github.com/bodgit/sevenzip/commit/9dddc718f94f9f34e4382a0a8923efa5d5e66c93))
* **deps:** update module github.com/pierrec/lz4/v4 to v4.1.27 ([#462](https://github.com/bodgit/sevenzip/issues/462)) ([f4764c5](https://github.com/bodgit/sevenzip/commit/f4764c59997cb819e06ae3f0f019c3ddf84d9127))
* **deps:** update module github.com/stangelandcl/ppmd to v0.1.1 ([#459](https://github.com/bodgit/sevenzip/issues/459)) ([9ab6e10](https://github.com/bodgit/sevenzip/commit/9ab6e109dac62115ee8eb8a7c0319475e4a6e386))
* **deps:** update module golang.org/x/sync to v0.22.0 ([#466](https://github.com/bodgit/sevenzip/issues/466)) ([d9d7777](https://github.com/bodgit/sevenzip/commit/d9d777733a22c5f4408d856bda97761979cbf19b))
* **deps:** update module golang.org/x/text to v0.40.0 ([#467](https://github.com/bodgit/sevenzip/issues/467)) ([4271f9b](https://github.com/bodgit/sevenzip/commit/4271f9b1e23036ea5c5e8a6d371fabd0ecc9e646))
* return EOF when buffer is empty ([#476](https://github.com/bodgit/sevenzip/issues/476)) ([b9f4edb](https://github.com/bodgit/sevenzip/commit/b9f4edb8a975656ee6d239b37598147db11a50f1))

## [1.6.4](https://github.com/bodgit/sevenzip/compare/v1.6.3...v1.6.4) (2026-05-22)


### Bug Fixes

* **lzma2:** prevent undefined bit shift overflow in dictionary calculation ([#456](https://github.com/bodgit/sevenzip/issues/456)) ([8d9854b](https://github.com/bodgit/sevenzip/commit/8d9854bb7d60fe32cf2cd82c59db1ff60d0c875b))
* Override ppmd package with 32-bit fix ([#458](https://github.com/bodgit/sevenzip/issues/458)) ([38c26cd](https://github.com/bodgit/sevenzip/commit/38c26cddc07f138dec12d6b6adbd8a6186673736)), closes [#457](https://github.com/bodgit/sevenzip/issues/457)
* **types:** prevent implicit 32-bit overflow panic and OOM DoS in checkUint64 ([#453](https://github.com/bodgit/sevenzip/issues/453)) ([c9e301e](https://github.com/bodgit/sevenzip/commit/c9e301ea8886d9c6068d8662aed751dfd324acb1))

## [1.6.3](https://github.com/bodgit/sevenzip/compare/v1.6.2...v1.6.3) (2026-05-22)


### Bug Fixes

* **deps:** update module github.com/klauspost/compress to v1.18.6 ([#441](https://github.com/bodgit/sevenzip/issues/441)) ([e76b100](https://github.com/bodgit/sevenzip/commit/e76b100e060196e0d5d32d456e3c518f7a377e0c))
* **deps:** update module golang.org/x/text to v0.37.0 ([#446](https://github.com/bodgit/sevenzip/issues/446)) ([fa85316](https://github.com/bodgit/sevenzip/commit/fa85316bcfeeadfc71f3b28e456dec34f8402962))
* ppmd support ([#451](https://github.com/bodgit/sevenzip/issues/451)) ([f07faff](https://github.com/bodgit/sevenzip/commit/f07fafff0ca6d416b2455c3d7cbfabf74ffe2679))
* protect against specially crafted archives setting high AES cycles ([#448](https://github.com/bodgit/sevenzip/issues/448)) ([ec43e2b](https://github.com/bodgit/sevenzip/commit/ec43e2b9539052c77c5dbc804534887096cd5c6a))

## [1.6.2](https://github.com/bodgit/sevenzip/compare/v1.6.1...v1.6.2) (2026-04-28)


### Bug Fixes

* Add ARM64 filter support ([#395](https://github.com/bodgit/sevenzip/issues/395)) ([8648ac7](https://github.com/bodgit/sevenzip/commit/8648ac720dde1f74f152548e85fb8e3bd24c3e0a))
* **deps:** update go4.org digest to a507140 ([#422](https://github.com/bodgit/sevenzip/issues/422)) ([367448a](https://github.com/bodgit/sevenzip/commit/367448ab2194081b2a36a702e210124e0d82a9be))
* **deps:** update module github.com/andybalholm/brotli to v1.2.1 ([#425](https://github.com/bodgit/sevenzip/issues/425)) ([63d4609](https://github.com/bodgit/sevenzip/commit/63d4609e64a621b26cee6e35cce72bef053fea35))
* **deps:** update module github.com/klauspost/compress to v1.18.5 ([#426](https://github.com/bodgit/sevenzip/issues/426)) ([c01c118](https://github.com/bodgit/sevenzip/commit/c01c1187479ec2c563e418213347d31493905365))
* **deps:** update module github.com/pierrec/lz4/v4 to v4.1.26 ([#427](https://github.com/bodgit/sevenzip/issues/427)) ([189b20d](https://github.com/bodgit/sevenzip/commit/189b20d6602bbe0d796800233f2e21520b746aa6))
* **deps:** update module github.com/spf13/afero to v1.15.0 ([#431](https://github.com/bodgit/sevenzip/issues/431)) ([960c916](https://github.com/bodgit/sevenzip/commit/960c91607dc9f4a8e911d15b770a7c394e2706c4))
* **deps:** update module golang.org/x/sync to v0.20.0 ([#432](https://github.com/bodgit/sevenzip/issues/432)) ([aa1e391](https://github.com/bodgit/sevenzip/commit/aa1e3915fa76dab329aa3aa0f47315ead4c9ffa1))
* **deps:** update module golang.org/x/text to v0.36.0 ([#433](https://github.com/bodgit/sevenzip/issues/433)) ([dbed104](https://github.com/bodgit/sevenzip/commit/dbed1043297a5cceaff96c5aaa7ec52c4989e73e))
* Handle streams with no files ([#401](https://github.com/bodgit/sevenzip/issues/401)) ([fe03793](https://github.com/bodgit/sevenzip/commit/fe0379373743f88bc62bef15661bf1125666ffdc))
* Prevent panics discovered by fuzzing ([#402](https://github.com/bodgit/sevenzip/issues/402)) ([740fcf9](https://github.com/bodgit/sevenzip/commit/740fcf91a86fb010fd60a11456743e911de893f5))

## [1.6.1](https://github.com/bodgit/sevenzip/compare/v1.6.0...v1.6.1) (2025-04-26)


### Bug Fixes

* Handle CRC being in the unpackInfo ([#346](https://github.com/bodgit/sevenzip/issues/346)) ([695062b](https://github.com/bodgit/sevenzip/commit/695062bf4652faeafbf2002dc34c48a89876fd5b))
* Make it possible to override decompressor for existing method ([#302](https://github.com/bodgit/sevenzip/issues/302)) ([63e8b07](https://github.com/bodgit/sevenzip/commit/63e8b079422b762247664e2ff144cac49be1366a))

## [1.6.0](https://github.com/bodgit/sevenzip/compare/v1.5.2...v1.6.0) (2024-11-17)


### Features

* Add ReadError to wrap I/O errors ([#278](https://github.com/bodgit/sevenzip/issues/278)) ([d38d0aa](https://github.com/bodgit/sevenzip/commit/d38d0aaf74e642d9004b8fee09ab93befeffd174))

## [1.5.2](https://github.com/bodgit/sevenzip/compare/v1.5.1...v1.5.2) (2024-08-29)


### Bug Fixes

* Avoid panic in Reader init (empty2.7z); header.filesInfo is nil. ([#252](https://github.com/bodgit/sevenzip/issues/252)) ([10d7550](https://github.com/bodgit/sevenzip/commit/10d75506fa01719e9e0f074c4e7b3c3b96f4233d))
* Lint fixes ([#253](https://github.com/bodgit/sevenzip/issues/253)) ([c82d2e9](https://github.com/bodgit/sevenzip/commit/c82d2e90e52ae81797b0f790fabe90baf35bf581))

## [1.5.1](https://github.com/bodgit/sevenzip/compare/v1.5.0...v1.5.1) (2024-04-05)


### Performance Improvements

* Add AES key caching ([#189](https://github.com/bodgit/sevenzip/issues/189)) ([3d794c2](https://github.com/bodgit/sevenzip/commit/3d794c26c683fe80def4496d49106679b868ae2e))
* Don't use pools for streams with one file ([#194](https://github.com/bodgit/sevenzip/issues/194)) ([b4cfdcf](https://github.com/bodgit/sevenzip/commit/b4cfdcfe0a64380d64c112d41a870dc8c33c1274))

## [1.5.0](https://github.com/bodgit/sevenzip/compare/v1.4.5...v1.5.0) (2024-02-08)


### Features

* Export the folder/stream identifier ([#169](https://github.com/bodgit/sevenzip/issues/169)) ([187a49e](https://github.com/bodgit/sevenzip/commit/187a49e243ec0618b527851fcee0503d8436e7c2))

## [1.4.5](https://github.com/bodgit/sevenzip/compare/v1.4.4...v1.4.5) (2023-12-12)


### Bug Fixes

* Handle lack of CRC digests ([#143](https://github.com/bodgit/sevenzip/issues/143)) ([4ead944](https://github.com/bodgit/sevenzip/commit/4ead944ad71398931b70a09ea40ba9ce742f4bf7))
* Handle small reads in branch converters ([#144](https://github.com/bodgit/sevenzip/issues/144)) ([dfaf538](https://github.com/bodgit/sevenzip/commit/dfaf538402be45e6cd12064b3d49e7496d2b22f4))

## [1.4.4](https://github.com/bodgit/sevenzip/compare/v1.4.3...v1.4.4) (2023-11-06)


### Bug Fixes

* Handle panic when unpack info is missing ([#117](https://github.com/bodgit/sevenzip/issues/117)) ([db3ba77](https://github.com/bodgit/sevenzip/commit/db3ba775286aa4efce8fdd1c398bf2bd4dfba37d))
