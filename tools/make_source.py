#!/usr/bin/env python3
"""
Builds the public source-code archives for luk45.com (source/<app>-<version>-source.zip).

Only files on an explicit allow-list are copied: the Gradle build, the wrapper, and each module's build file and
src/ tree. Everything else (local.properties, IDE folders, build output, AI notes, reference copies of other
projects, store listings, keystores...) never enters the archive. A LICENSE (MIT), a NOTICE (third-party parts)
and a README are written in, and the result is run through tools/release_check.py before it is zipped.

    # a normal single-app Gradle project
    python -I tools/make_source.py project <project dir> <app id>

    # NovaStrike / NovaSat / NovaSol, assembled from the NovaCoreHub build into a standalone project
    python -I tools/make_source.py hub <piper-app-android dir> <novastrike|novasat|novasol>

App ids and versions are in APPS below. Paths on this machine are in CLAUDE.local.md (not published).
"""
from __future__ import annotations

import re
import shutil
import subprocess
import sys
import zipfile
from fnmatch import fnmatch
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STAGING = ROOT / ".staging" / "src"
OUT = ROOT / "source"
YEAR = "2026"
HOLDER = "NovaCore"

LICENSE = f"""MIT License

Copyright (c) {YEAR} {HOLDER}

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

Third-party files included in this project keep their own licences: see NOTICE.md.
"""

# Third-party parts, by what each app contains. Runtime services are listed too, with their terms.
ANDROIDX = "AndroidX and Jetpack Compose (Google): Apache License 2.0, fetched by Gradle, not included."
KOTLIN = "Kotlin standard library and coroutines (JetBrains): Apache License 2.0, fetched by Gradle, not included."
OKHTTP = "OkHttp (Square): Apache License 2.0, fetched by Gradle, not included."
PLAY = "Google Play services: Android Software Development Kit License, fetched by Gradle, not included."
THREE = "`three.module.js`, `addons/OrbitControls.js`: three.js, © 2010-present three.js authors, MIT License."
SATJS = "`satellite.es.js`: satellite.js, © 2013 Shashwat Kandadai and contributors, MIT License (SGP4 after Vallado et al.)."
D3 = "`d3.min.js`: D3, © 2010-2023 Mike Bostock, ISC License."
TOPO = "`topojson-client.min.js`: TopoJSON Client, © 2012-2019 Michael Bostock, ISC License."
ATLAS = "`countries-50m.json`, `land-50m.json`: World Atlas TopoJSON (Mike Bostock, ISC), from Natural Earth (public domain)."
EARTH = "`earth-blue-marble.jpg`, `earth-night.jpg`: NASA Blue Marble and Black Marble imagery (NASA Earth Observatory, public domain)."
HYG = "Star and Messier data (`stars.json`, `dso.json`): HYG Database v4.1 by astronexus, CC BY-SA 4.0. These data files are shared under CC BY-SA 4.0, not MIT."
STELL = "Constellation figures (`constellations.json`): Stellarium's \"modern\" sky culture, CC BY-SA 4.0. This data file is shared under CC BY-SA 4.0, not MIT."
CELES = "Orbital elements and space weather (`seed/*.json`, `SW-All.csv`): CelesTrak (celestrak.org), included as a first-run copy and refreshed from CelesTrak."
MSIS = "`msis21.parm`: NRLMSIS 2.1 model parameters, U.S. Naval Research Laboratory (public release)."
EGM = "`egm96_to36.txt`: EGM96 geopotential coefficients (NASA GSFC / NIMA), public domain."
OSM = "Map tiles: © OpenStreetMap contributors (ODbL), loaded at run time."
ESRI = "Map tiles: Esri, HERE, Garmin, © OpenStreetMap contributors, loaded at run time under Esri's terms."
BLITZ = "Lightning data: Blitzortung.org, loaded at run time; for private, non-commercial use only."
METEO = "Weather: Open-Meteo.com (CC BY 4.0), loaded at run time."
NASA_ECL = "Eclipse elements and paths: NASA GSFC eclipse predictions by Fred Espenak (eclipse.gsfc.nasa.gov), loaded at run time."
OSRM = "Drive times: the public OSRM demo server (project-osrm.org), loaded at run time; fair use, at most one request a second."
OSMDROID = "osmdroid (osmdroid contributors): Apache License 2.0, fetched by Gradle, not included."
OURAIRPORTS = "`airports.bin`: airports and heliports from OurAirports (ourairports.com), public domain."
ADSB = "Aircraft positions: adsb.fi open data (cited and linked, as adsb.fi asks) and adsb.lol, which contains information from adsb.lol made available under the Open Database License (ODbL) 1.0; both loaded at run time."
FIRMS = "Satellite fire detections: NASA FIRMS (VIIRS NOAA-20), loaded at run time."
AGENCIES = "Official fire areas: © State of New South Wales (NSW Rural Fire Service). For current information go to www.rfs.nsw.gov.au. (CC BY 4.0); and NIFC WFIGS (USA, public domain); loaded at run time."
GIBS = "Satellite imagery: NASA GIBS (Global Imagery Browse Services), loaded at run time."
CAMS = "Smoke: Open-Meteo.com air-quality API (CC BY 4.0), with data from the Copernicus Atmosphere Monitoring Service, loaded at run time."
OVERPASS = "Fire stations: © OpenStreetMap contributors (ODbL), via the Overpass API (overpass-api.de), loaded at run time."
OPENFREEMAP = "Runways and helipads: OpenFreeMap vector tiles (OpenMapTiles schema), © OpenStreetMap contributors (ODbL), loaded at run time."
PHOTOS = "Aircraft photos: Planespotters.net thumbnails (© the photographer, linked to the photo's page, as Planespotters' terms allow) and Wikimedia Commons (with author and licence), loaded at run time."

APPS = {
    "novafire": dict(name="NovaFire", version="1.0.3", package="com.supernova.firetracker",
                     summary="A live fire map: the fires burning around you, every aircraft overhead, the fire service picked out among them, and an alert when one takes off near you.",
                     notices=[ANDROIDX, KOTLIN, OKHTTP, OSMDROID, OURAIRPORTS, ADSB, FIRMS, AGENCIES, GIBS, CAMS, OVERPASS,
                              OPENFREEMAP, PHOTOS, OSM],
                     # a saved agency feed that no test reads: real fire perimeters, nothing to publish it for
                     leave_out=["app/src/test/resources/rfs_sample.json"]),
    "novacell": dict(name="NovaCell", version="2.1.1", package="com.signalmapper.app",
                     summary="Records your network type, signal strength and serving tower as you travel, and paints them on a map.",
                     notices=[ANDROIDX, KOTLIN, PLAY, OSM]),
    "novachat": dict(name="NovaChat", version="1.5.1", package="com.example.blechat",
                     summary="Offline, end-to-end encrypted family chat over Bluetooth and Wi-Fi Direct, relayed phone to phone, with photos, files and games.",
                     notices=[ANDROIDX, KOTLIN, PLAY]),
    "novakeys": dict(name="NovaKeys", version="1.1.0", package="com.novakeys.piano",
                     summary="A glowing piano with exactly the keys you choose, that listens to a real piano and writes down what you play.",
                     notices=[ANDROIDX, KOTLIN]),
    "novaloc": dict(name="NovaLoc", version="1.0", package="com.novaloc.app",
                    summary="Names every satellite behind your GPS fix, with its orbit, and finds it in the sky.",
                    notices=[ANDROIDX, KOTLIN, THREE, SATJS, EARTH, HYG, STELL, CELES]),
    "novascope": dict(name="NovaScope", version="1.0", package="com.novascope.app",
                      summary="Hold the phone up and see the stars, planets and Messier objects drawn where they are.",
                      notices=[ANDROIDX, KOTLIN, HYG, STELL]),
    "novastrike": dict(name="NovaStrike", version="1.1", package="com.supernova.lightning", hub_module="lightning",
                       summary="A live lightning map: each strike's thunder spreads as a sound wave, with a countdown to when it reaches you.",
                       notices=[ANDROIDX, KOTLIN, OKHTTP, BLITZ, METEO, ESRI]),
    "novasat": dict(name="NovaSat", version="2.0", package="com.novasat.app", hub_module="novasat",
                    summary="Every catalogued satellite on a 3D globe, with physics-based re-entry forecasts computed on the phone.",
                    notices=[ANDROIDX, KOTLIN, THREE, SATJS, D3, TOPO, ATLAS, EARTH, CELES, MSIS, EGM]),
    "novasol": dict(name="NovaSol", version="1.1", package="com.supernova.eclipse", hub_module="novasol",
                    summary="Every solar eclipse from 1950 to 2100, the path of totality on a map, a live countdown and the best spots near you.",
                    notices=[ANDROIDX, KOTLIN, OKHTTP, NASA_ECL, METEO, OSRM, OSM]),
}

GITIGNORE = """# Gradle and Android Studio
.gradle/
build/
.kotlin/
.idea/
*.iml
.cxx/
captures/
# Machine-specific: never commit
local.properties
keystore.properties
*.jks
*.keystore
"""

ROOT_FILES = ["settings.gradle.kts", "settings.gradle", "build.gradle.kts", "build.gradle", "gradle.properties",
              "gradlew", "gradlew.bat", "gradle/libs.versions.toml", "gradle/wrapper/gradle-wrapper.jar",
              "gradle/wrapper/gradle-wrapper.properties"]
MODULE_FILES = ["build.gradle.kts", "build.gradle", "proguard-rules.pro", "consumer-rules.pro"]
MODULE_TREES = ["src/main", "src/test", "src/androidTest"]
SKIP_IN_TREES = {".DS_Store", "Thumbs.db", "desktop.ini"}
# Caches and local leftovers that can sit inside src/ (Python pickles hold the absolute path they were made in).
SKIP_GLOBS = ["*.pkl", "*.pickle", "*.pyc", "*.pyo", "*.log", "*.tmp", "*.bak", "*.orig", "*~", "*.swp"]
SKIP_DIRS = {"__pycache__", ".pytest_cache", ".idea", ".gradle", "build", ".cxx"}


def copy_file(src: Path, dst: Path):
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)


def copy_tree(src: Path, dst: Path):
    for p in sorted(src.rglob("*")):
        rel = p.relative_to(src)
        if any(part in SKIP_DIRS for part in rel.parts[:-1]) or any(fnmatch(p.name, g) for g in SKIP_GLOBS):
            print(f"  left out: {p.name}")
            continue
        if p.is_file() and p.name not in SKIP_IN_TREES:
            copy_file(p, dst / p.relative_to(src))


PRIVATE_FILE = ROOT / ".release-check.private"
TEXT_SUFFIXES = {".kt", ".kts", ".java", ".md", ".xml", ".js", ".mjs", ".html", ".css", ".json", ".txt", ".toml",
                 ".properties", ".pro", ".gradle", ".py", ".csv", ".glsl", ".frag", ".vert"}


def private_rewrites() -> list[tuple[bytes, bytes]]:
    """`rewrite: <exact text> => <replacement>` lines in .release-check.private (git-ignored): personal details in
    comments or READMEs (say, the owner's own phone) replaced in the published copy only. They are private so this
    public tool never repeats what it removes."""
    out = []
    if PRIVATE_FILE.exists():
        for line in PRIVATE_FILE.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line.startswith("rewrite:"):
                old, sep, new = line[8:].partition(" =>")
                if sep and old.strip():
                    out.append((old.strip().encode("utf-8"), new.strip().encode("utf-8")))
    return out


def apply_rewrites(stage: Path):
    rules = private_rewrites()
    for p in sorted(stage.rglob("*")):
        if not (p.is_file() and p.suffix.lower() in TEXT_SUFFIXES):
            continue
        data = p.read_bytes()  # bytes: line endings and encoding stay exactly as they were
        new = data
        for old, rep in rules:
            new = new.replace(old, rep)
        if new != data:
            p.write_bytes(new)
            print(f"  rewrote a private detail in {p.relative_to(stage).as_posix()}")


def readme(app: dict, how_to_build: str) -> str:
    notes = "\n".join(f"- {n}" for n in app["notices"])
    return f"""# {app['name']} {app['version']}

{app['summary']}

Part of NovaCore: small Android apps that make the invisible visible. The ready-to-install APK is at
https://www.luk45.com/.

## Build

You need Android Studio (or the Android SDK and a JDK 17). Open this folder in Android Studio, or from a terminal:

```
{how_to_build}
```

Android Studio writes `local.properties` with your SDK's location the first time it opens the project; from a
terminal, set `ANDROID_HOME` instead. Release builds are signed with your own debug key so they install on your
phone; they won't install over the APK from the website, which is signed with a different key.

Package name: `{app['package']}`.

## Licence

NovaCore's code is under the MIT License (`LICENSE`). Third-party parts keep their own licences:

{notes}
"""


def notice(app: dict) -> str:
    return "# Third-party notices\n\n" + "\n".join(f"- {n}" for n in app["notices"]) + "\n"


def finish(app_id: str, stage: Path) -> Path:
    app = APPS[app_id]
    for rel in app.get("leave_out", []):  # files of the project that are not published (each says why in APPS)
        (stage / rel).unlink(missing_ok=True)
        print(f"  left out: {rel}")
    (stage / "LICENSE").write_text(LICENSE, encoding="utf-8", newline="\n")
    (stage / "NOTICE.md").write_text(notice(app), encoding="utf-8", newline="\n")
    (stage / ".gitignore").write_text(GITIGNORE, encoding="utf-8", newline="\n")
    if not (stage / "README.md").exists():
        (stage / "README.md").write_text(readme(app, "gradlew assembleRelease     # Windows: gradlew.bat assembleRelease"),
                                         encoding="utf-8", newline="\n")
    else:  # keep the project's own technical README, under a public header with the licence
        own = (stage / "README.md").read_text(encoding="utf-8")
        head = readme(app, "gradlew assembleRelease     # Windows: gradlew.bat assembleRelease")
        (stage / "README.md").write_text(head + "\n---\n\n## Notes from development\n\n" + own, encoding="utf-8", newline="\n")
    apply_rewrites(stage)

    # The release check must pass on exactly what will be zipped.
    check = subprocess.run([sys.executable, "-I", str(ROOT / "tools" / "release_check.py"), str(stage)])
    if check.returncode != 0:
        sys.exit(f"!! {app_id}: the release check found something. Fix it (or review and allow-list it) before publishing.")

    OUT.mkdir(exist_ok=True)
    out = OUT / f"{app_id}-{app['version']}-source.zip"
    folder = f"{app['name']}-{app['version']}"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for p in sorted(stage.rglob("*")):
            if p.is_file():
                info = zipfile.ZipInfo(f"{folder}/{p.relative_to(stage).as_posix()}", date_time=(2026, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = (0o755 if p.name == "gradlew" else 0o644) << 16
                z.writestr(info, p.read_bytes())  # fixed dates: no build-machine timestamps in the archive
    print(f"wrote {out.relative_to(ROOT)} ({out.stat().st_size / 1048576:.1f} MiB)")
    return out


def fresh_stage(app_id: str) -> Path:
    stage = STAGING / app_id
    if stage.exists():
        shutil.rmtree(stage)
    stage.mkdir(parents=True)
    return stage


def from_project(project: Path, app_id: str) -> Path:
    stage = fresh_stage(app_id)
    for f in ROOT_FILES:
        if (project / f).is_file():
            copy_file(project / f, stage / f)
    settings = next((project / s for s in ("settings.gradle.kts", "settings.gradle") if (project / s).is_file()), None)
    modules = re.findall(r'include\(\s*"(:[^"]+)"', settings.read_text(encoding="utf-8")) if settings else [":app"]
    for m in modules:
        mdir = m.lstrip(":").replace(":", "/")
        for f in MODULE_FILES:
            if (project / mdir / f).is_file():
                copy_file(project / mdir / f, stage / mdir / f)
        for t in MODULE_TREES:
            if (project / mdir / t).is_dir():
                copy_tree(project / mdir / t, stage / mdir / t)
    if (project / "README.md").is_file():
        copy_file(project / "README.md", stage / "README.md")

    vnames = [re.search(r'versionName\s*=\s*"([^"]+)"', (stage / m.lstrip(":").replace(":", "/") / "build.gradle.kts")
                        .read_text(encoding="utf-8")) for m in modules
              if (stage / m.lstrip(":").replace(":", "/") / "build.gradle.kts").is_file()]
    vnames = [v.group(1) for v in vnames if v]
    assert APPS[app_id]["version"] in vnames, f"APPS says {APPS[app_id]['version']} but the project builds {vnames}"

    bundle_kit(project, stage)
    return finish(app_id, stage)


KIT_DIR = "novacore-kit"


def bundle_kit(project: Path, stage: Path):
    """Some apps (NovaChat) compile NovaCoreHub's design kit straight from a NovaCoreHub checkout next to them
    (`novacore.kit=` in gradle.properties). The archive has to build on its own, so it carries a copy of the kit and
    points the property at it."""
    props = stage / "gradle.properties"
    if not props.is_file():
        return
    text = props.read_bytes().decode("utf-8")  # bytes: keep the file's own line endings
    m = re.search(r"(?m)^novacore\.kit=([^\r\n]*?)\s*$", text)
    if not m:
        return
    kit = (project / m.group(1)).resolve()
    if not (kit / "com/novacore/hub/core").is_dir():
        sys.exit(f"!! novacore.kit points at {kit}, which has no com/novacore/hub/core")
    copy_tree(kit, stage / KIT_DIR)
    nl = "\r\n" if "\r\n" in text else "\n"
    public = (f"# NovaCore's design kit (NovaDesign.kt, NovaKit.kt, HubChrome.kt), shared by every NovaCore app.{nl}"
              f"# A copy is included in {KIT_DIR}/. Relative to this folder.{nl}"
              f"novacore.kit={KIT_DIR}")
    # Replace the property and the comment lines right above it.
    text = re.sub(r"(?m)(^#[^\n]*\n)*^novacore\.kit=[^\r\n]*", lambda _: public, text, count=1)
    props.write_bytes(text.encode("utf-8"))
    print(f"  bundled the design kit into {KIT_DIR}/")


def from_hub(hub: Path, app_id: str) -> Path:
    """A standalone Gradle project: app/ (the standalone flavour, flattened) + novacore/hub-core + the app's module."""
    app = APPS[app_id]
    module = app["hub_module"]
    stage = fresh_stage(app_id)
    # The hub's Gradle version, with a matching set of standard wrapper scripts (the hub has no gradlew.bat).
    for f in ["gradle/wrapper/gradle-wrapper.properties", "gradle.properties"]:
        copy_file(hub / f, stage / f)
    templates = ROOT / "tools" / "templates"
    (stage / "gradlew").write_bytes((templates / "gradlew").read_bytes().replace(b"\r\n", b"\n"))  # LF, or it fails on macOS/Linux
    copy_file(templates / "gradlew.bat", stage / "gradlew.bat")
    copy_file(templates / "gradle-wrapper.jar", stage / "gradle/wrapper/gradle-wrapper.jar")

    # version catalog: only the entries the three modules use
    cat = (hub / "gradle/libs.versions.toml").read_text(encoding="utf-8")
    keep_libs = ["androidx-core-ktx", "androidx-activity-compose", "androidx-lifecycle-runtime-compose",
                 "androidx-lifecycle-viewmodel-compose", "androidx-compose-bom", "androidx-compose-ui",
                 "androidx-compose-ui-graphics", "androidx-compose-ui-tooling", "androidx-compose-ui-tooling-preview",
                 "androidx-compose-foundation", "androidx-compose-material3", "okhttp", "junit", "org-json"]
    keep_vers = ["coreKtx", "activity", "lifecycle", "composeBom", "okhttp", "junit", "orgJson"]
    vers = [l for l in cat.split("[libraries]")[0].splitlines() if re.match(r"\s*(\w+)\s*=", l) and re.match(r"\s*(\w+)", l).group(1) in keep_vers]
    libs = [l for l in cat.split("[libraries]")[1].splitlines() if re.match(r"\s*([\w-]+)\s*=", l) and re.match(r"\s*([\w-]+)", l).group(1) in keep_libs]
    (stage / "gradle/libs.versions.toml").write_text("[versions]\n" + "\n".join(v.split("#")[0].rstrip() for v in vers) +
                                                     "\n\n[libraries]\n" + "\n".join(libs) + "\n", encoding="utf-8", newline="\n")

    (stage / "settings.gradle.kts").write_text(f'''pluginManagement {{
    repositories {{
        google()
        mavenCentral()
        gradlePluginPortal()
    }}
}}
dependencyResolutionManagement {{
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {{
        google()
        mavenCentral()
    }}
}}
rootProject.name = "{app['name']}"

// {app['name']} is one of the apps of NovaCoreHub. This project builds it on its own:
//   app/                the activity, launcher icon and name
//   novacore/hub-core   NovaCore's design system (colours, type, components) shared by every app
//   novacore/{module:<12}{app['name']} itself
include(":app", ":novacore:hub-core", ":novacore:{module}")
''', encoding="utf-8", newline="\n")
    (stage / "build.gradle.kts").write_text('''// Plugin versions only; each module has its own build file.
plugins {
    id("com.android.application") version "8.9.2" apply false
    id("com.android.library") version "8.9.2" apply false
    kotlin("android") version "2.1.21" apply false
    kotlin("plugin.compose") version "2.1.21" apply false
}
''', encoding="utf-8", newline="\n")

    for m in ("hub-core", module):
        src = hub / "novacore" / m
        for f in MODULE_FILES:
            if (src / f).is_file():
                copy_file(src / f, stage / "novacore" / m / f)
        for t in MODULE_TREES:
            if (src / t).is_dir():
                copy_tree(src / t, stage / "novacore" / m / t)

    # app/: the standalone module's main + this flavour, flattened into one plain app
    sa = hub / "novacore/standalone"
    gradle = (sa / "build.gradle.kts").read_text(encoding="utf-8")
    flavor = re.search(r'create\("' + app_id + r'"\)\s*\{(.*?)\n        \}', gradle, re.S).group(1)
    app_ident = re.search(r'applicationId = "([^"]+)"', flavor).group(1)
    vcode = re.search(r"versionCode = (\d+)", flavor).group(1)
    vname = re.search(r'versionName = "([^"]+)"', flavor).group(1)
    assert vname == app["version"], f"APPS says {app['version']} but the hub builds {vname}"
    (stage / "app").mkdir()
    (stage / "app/build.gradle.kts").write_text(f'''import org.jetbrains.kotlin.gradle.dsl.JvmTarget

// {app['name']} as its own app: an activity that shows the {module} module's screen.
plugins {{
    id("com.android.application")
    kotlin("android")
    kotlin("plugin.compose")
}}

android {{
    namespace = "com.novacore.standalone"
    compileSdk = 36

    defaultConfig {{
        applicationId = "{app_ident}"
        minSdk = 26
        targetSdk = 36
        versionCode = {vcode}
        versionName = "{vname}"
    }}

    buildTypes {{
        release {{
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            // Signed with your local debug key, so a release build installs straight onto your phone.
            signingConfig = signingConfigs.getByName("debug")
        }}
    }}
    compileOptions {{
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }}
    buildFeatures {{ compose = true }}
    packaging {{
        resources {{
            excludes += setOf(
                "/META-INF/{{AL2.0,LGPL2.1}}",
                "/META-INF/*.version",
                "/META-INF/**/*.kotlin_builtins",
                "DebugProbesKt.bin",
                "kotlin-tooling-metadata.json",
            )
        }}
    }}
    dependenciesInfo {{
        includeInApk = false
        includeInBundle = false
    }}
}}

kotlin {{ compilerOptions {{ jvmTarget.set(JvmTarget.JVM_17) }} }}

dependencies {{
    implementation(project(":novacore:hub-core"))
    implementation(project(":novacore:{module}"))
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.material3)
}}
''', encoding="utf-8", newline="\n")
    copy_file(sa / "proguard-rules.pro", stage / "app/proguard-rules.pro")
    copy_tree(sa / "src/main/res", stage / "app/src/main/res")
    copy_tree(sa / f"src/{app_id}/res", stage / "app/src/main/res")
    copy_tree(sa / f"src/{app_id}/java", stage / "app/src/main/java")
    main_manifest = (sa / "src/main/AndroidManifest.xml").read_text(encoding="utf-8")
    flavor_manifest = (sa / f"src/{app_id}/AndroidManifest.xml").read_text(encoding="utf-8")
    app_attrs = re.search(r"<application(.*?)/>", main_manifest, re.S).group(1).rstrip()
    flavor_app = re.search(r"<application([^>]*)>(.*)</application>", flavor_manifest, re.S)
    merged = f'''<?xml version="1.0" encoding="utf-8"?>
<!-- {app['name']}'s permissions, services and features come from novacore/{module}'s manifest. -->
<manifest xmlns:android="http://schemas.android.com/apk/res/android">

    <application{app_attrs}{flavor_app.group(1).rstrip()}>{flavor_app.group(2).rstrip()}
    </application>
</manifest>
'''
    (stage / "app/src/main/AndroidManifest.xml").write_text(merged, encoding="utf-8", newline="\n")
    return finish(app_id, stage)


def main(argv: list[str]):
    if len(argv) != 3 or argv[0] not in ("project", "hub") or argv[2] not in APPS:
        sys.exit(__doc__)
    mode, path, app_id = argv[0], Path(argv[1]), argv[2]
    if mode == "hub" and "hub_module" not in APPS[app_id]:
        sys.exit(f"{app_id} is not a NovaCoreHub app")
    (from_hub if mode == "hub" else from_project)(path, app_id)


if __name__ == "__main__":
    main(sys.argv[1:])
