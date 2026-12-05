# Vendored fonts: IBM Plex Sans and IBM Plex Mono

## Why

`next build` used to fetch these from Google Fonts. A transient network failure
failed `publish-frontend` (build 319) and blocked a deploy (TheHub #62777). The
files are now in the repo and loaded by `next/font/local` in `app/layout.tsx`,
so the build needs no network and takes no unpinned third-party input. The
running app serves them from its own origin (`/_next/static/media/...`); the CSP
needs only `font-src 'self' data:`.

## Provenance

Official IBM Plex releases, `https://github.com/IBM/plex`:

| Family | Release (GitHub tag / npm) | Font version |
| --- | --- | --- |
| IBM Plex Sans | `@ibm/plex-sans@1.3.6` release asset `ibm-plex-sans.zip` (sha256 `a52bd405...a5de1`) = npm `@ibm/plex-sans@2.0.0` | 3.006 |
| IBM Plex Mono | `@ibm/plex-mono@2.5.0` release asset `ibm-plex-mono.zip` (sha256 `6d23f012...c481c`) = npm `@ibm/plex-mono@2.5.0` | 2.005 |

The release zips and the npm tarballs carry byte-identical files (checked for
all six). The npm package was used only to fetch them; nothing here is a runtime
or build dependency and `package.json` is unchanged.

Only the weights the app uses (400 Regular, 500 Medium, 600 SemiBold), normal
style, from the `fonts/split/woff2` `Latin1` subset (Basic Latin, Latin-1
Supplement, general punctuation, euro and a few more; the same coverage as the
`latin` subset Google served). Glyphs outside it (arrows, check marks, math
signs) fall back to the system font, as they did before.

## sha256

```
bdb53f2af84b15e0a742428f5e199dacc3e6fd60776f0aebd9f700e2c97c960f  IBMPlexSans-Regular-Latin1.woff2
668a0d9eabbfac0925f431988f56222b8b989ad66a0a78e91bc5889f73fe274a  IBMPlexSans-Medium-Latin1.woff2
8251b7fc61b580c2f52550fa69b3c49fb94fc333815ad301ca6b1f6d15420f85  IBMPlexSans-SemiBold-Latin1.woff2
e8993d946649b9d01abb1ed06d574b19d8ea3e66b5c3948602db335c44c18e56  IBMPlexMono-Regular-Latin1.woff2
41201b658a328b9d00368215c2f1102770f80b15952ab82631e4006255e6365d  IBMPlexMono-Medium-Latin1.woff2
b7acd05041ab65f3b7039e218ddd893065e11a07e85ea85019473152a51b6b7d  IBMPlexMono-SemiBold-Latin1.woff2
37784b44044a4ffd9256702b7c0982c37e5c8887ba90c6dca0479aea93dc898d  OFL-1.1-LICENSE.txt   (LF form; as IBM ships it, CRLF: 7e6b2818edbd8f6a01ae80641cc8f16a51080d08fb4e532be3a0b6f74adb07da)
```

`__tests__/self-hosted-fonts.test.ts` checks these hashes and that the folder
holds nothing else.

## Licence

SIL Open Font License 1.1 (`OFL-1.1-LICENSE.txt`, copyright IBM Corp., Reserved
Font Name "Plex"). The licence allows bundling and redistribution with software,
provided the licence travels with the fonts, the fonts are not sold on their
own, and a modified font does not use the Reserved Font Name. These files are
unmodified.

## To update

Fetch the new release, compare sha256 between the GitHub release zip and the npm
tarball, replace the files, update this file and the table in the test.
