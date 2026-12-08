# NovaCore site: how to publish safely

This repo is the NovaCore website (GitHub Pages, custom domain in `CNAME`): one page, `index.html`, offering
Android APKs (`apk/`), the apps' source code (`source/`) and, later, Windows apps. **The repo is public and
everything committed is published to the whole world**, including old commits, commit messages and author emails.
Deleting a file later does not unpublish it.

Machine-specific paths, where each app's project lives and the exact build commands are in `CLAUDE.local.md`
(git-ignored). Read it before building anything.

## The rule

Nothing personal or secret is ever published: not in the page, not in an APK, not in a source archive, not in a
commit message or a commit's author field. That covers:

- the owner's names, handles, emails, phone numbers, and those of family and friends;
- home folders and other local paths, machine and device names, the phones the owner uses, local network addresses;
- precise locations (home, school, work, places visited), and anything that narrows them down;
- passwords, API keys, tokens, keystores, signing keys, `local.properties`, databases, logs, crash dumps;
- AI assistant memory, chat history, notes, and folders of personal data;
- preferences baked into an app: a default location, presets named after the owner's things, saved contacts or
  devices. Defaults must be neutral (a city centre, UTC, a well-known example).

If you are not sure whether something is personal, leave it out and ask the owner.

## Files that never leave this machine (git-ignored)

| File | What it is |
|---|---|
| `.release-check.private` | The owner's personal patterns (one regex per line), `allow:` lines for matches that were reviewed and are safe, and `rewrite:` rules that `tools/make_source.py` applies to source archives. Never copy its contents into a public file. If it is missing, stop and ask the owner. |
| `CLAUDE.local.md` | Paths, build commands, private notes. |
| `.claude/` | Claude Code settings. They contain local paths: never commit them. |
| `References/`, `ClaudeContext/` | Working copies of projects and the design-language doc. |
| `.staging/` | Scratch space for source archives. |

## Before every commit

1. `python -I tools/release_check.py` must print **CLEAN**. With no arguments it scans everything git would
   publish, and looks inside APKs and zips: dex strings, resources, native libraries, nested archives, and image
   metadata (EXIF/GPS). It also prints each APK's package, version and signing certificate's SHA-256, and flags debug builds.
2. `python -I tools/check_site.py` must print OK. Every size and SHA-256 on the page matches its file, every link
   works, and every file in `apk/` and `source/` is listed. `--fix` rewrites the sizes and checksums from the files.
3. `git status` and `git diff --cached --stat`: you know what every staged file is.
4. `git config user.email` must be a `…@users.noreply.github.com` address. If it is not, don't commit: ask the
   owner to set it for this repo (GitHub → Settings → Emails shows theirs).
5. Commit messages say what changed, with no names, paths or personal context.

The owner pushes. Never force-push or rewrite history without the owner's explicit go-ahead.
`python -I tools/release_check.py --history` scans every past commit (files, messages, authors). Report what it
finds; don't fix history on your own.

A finding is fixed by removing the thing, not by allow-listing it. `tools/release-allowlist.txt`
(`rule <TAB> match glob <TAB> path glob [<TAB> sha256=…]`) is only for generic matches that were reviewed and are
not personal, such as a library's contact address or a data provider's credit. Pin an entry to the file's sha256
where you can. Matches of the personal patterns can only be allowed by `allow:` lines in the private file.

The check matches patterns. It can't tell that a comment says "my sister's phone" or that a seed file holds the
owner's street. Read what you publish as well: comments, READMEs, assets, seed and default data.

## Publishing an Android app update

1. Build a release APK of the new version. Raise `versionCode`, keep the `applicationId`, and sign with the same
   key as the APK already on the site, so it installs as an update and keeps people's data. The signing
   certificate's SHA-256 that `release_check.py` prints must be the same as the previous APK's.
2. `python -I tools/release_check.py apk/<app>-<version>.apk` must be CLEAN. That includes not being a debug
   build; NovaScope 1.0 is the one exception, a known preview, allowed by its exact checksum.
3. Install it over the previous version on a phone or emulator, open it and make sure it runs.
4. Put it in `apk/` as `<app>-<version>.apk` and delete the old file.
5. Update the app's card: version, build number, what's new, needs and data. Then `check_site.py --fix` for the
   size and checksum, and update the "updated <date>" status line in the hero.
6. Update its source archive too (below), so the code on the site matches the APK.

## Publishing source code

`tools/make_source.py` builds `source/<app>-<version>-source.zip`. It:

- copies an explicit allow-list only: the Gradle build, the wrapper, and each module's build file and `src/`;
- writes `LICENSE` (MIT, © NovaCore), `NOTICE.md` (third-party parts and services) and a README;
- applies the private `rewrite:` rules;
- runs the release check on exactly what will be zipped and refuses to zip if it fails;
- zips with fixed timestamps.

```
python -I tools/make_source.py project <project dir> <app>   # a normal single-app project
python -I tools/make_source.py hub <hub dir> <app>           # NovaStrike, NovaSat, NovaSol from NovaCoreHub
```

App names, versions and third-party notices are in `APPS` at the top of the script; update them with each release.
Then:

- Read through `.staging/src/<app>`, comments and READMEs especially. For anything personal the check missed, add
  a pattern (and a `rewrite:` if the text has to stay) to the private file, and rebuild.
- Make sure it builds from a clean unzip, with no `local.properties`: `ANDROID_HOME=<sdk> ./gradlew assembleDebug`.
- `check_site.py --fix`, then fill in the row in the Source section.

## Windows apps (not yet)

The Windows category and Windows source are placeholders until the owner asks for the first Windows app. When one
comes:

- serve it from `windows/<app>-<version>.exe`, and add `windows` to `DOWNLOAD_DIRS` in `tools/check_site.py`;
- give it a card like the Android ones (checksum via `data-for`, size via `data-size-for`) and a source row;
- before release, check the binary for its PDB path and other embedded build paths, which hold the build machine's
  user folder. Build with `/PDBALTPATH:%_PDB%` (MSVC) or strip them; `release_check.py` flags any home path left.

## The page

- One hand-written `index.html`: no build step, no external scripts, fonts, CDNs or analytics. Visitors are
  not tracked. Keep it that way.
- It follows the NovaCore design language mk2 (the full doc is local only):
  - tokens: Bg `#03070D`, Panel `#050D17`, Field `#07172A`, FieldHi `#0B223A`, DimLine `#0D3352`, Text `#C4F4FF`,
    DimText `#3C86B3`, Cyan `#14E3FF`; Amber and Green only as dots, text, hairlines or washes;
  - one focal glow per screen (the hero orb), hairlines instead of shadows;
  - sans for reading, mono for what the instrument says; uppercase only in small mono;
  - pill buttons (Primary Cyan with Bg text, Secondary, Quiet); lit segments; lead-dot cards; detail tiles;
  - logos are one family: a glowing ring (r 23–24, 9-wide halo at 20 % under a 2.6 rim) with one symbol inside;
  - motion: Arrive `cubic-bezier(.05,.7,.1,1)`, 160/300/420 ms; respect `prefers-reduced-motion`.
- Layout: glass top bar with the categories (Android · Windows · Source; the one being read is lit), the category
  row, the hero orb, then a section per category, install help and the footer (© NovaCore).
- `_config.yml` keeps `CLAUDE.md` and `tools/` off the website (they are still public in the repo).

To see it, use headless Chrome with `--force-prefers-reduced-motion` (otherwise the intro and reveals are
captured mid-animation). Chrome won't lay out a window narrower than about 500 px, so render phone widths in
an `<iframe>`.
