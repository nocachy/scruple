# AUR packaging

`scruple/PKGBUILD` builds both the command-line node (`scruple`) and the
desktop wallet/miner (`scruple-gui`) from the upstream release tag and installs
them system-wide, together with the desktop entry, AppStream metadata and
icons.

The package name on the AUR is [`scruple`](https://aur.archlinux.org/packages/scruple).
It is a **source** package (it compiles from the `v<pkgver>` GitHub tarball), so
it is architecture `x86_64` only, matching upstream's release targets. The
existing `scruple-bin` package ships the prebuilt binaries instead; install one
or the other, not both.

## Why `options=('!lto')`

Arch's default `CFLAGS`/`CXXFLAGS`/`LDFLAGS` enable `-flto=auto`. The
`randomx-rs` and `ring` crates compile bundled C/C++ into static libraries, and
with LTO enabled the final Rust link fails with undefined symbols:

```
ld.lld: error: undefined symbol: randomx_calculate_hash
ld.lld: error: undefined symbol: ring_core_0_17_14__LIMBS_less_than
```

Disabling LTO for this package (`options=('!lto')`) avoids it.

## Cargo git dependency

Since `v0.1.0` the federated eCash support depends on the `scruple-cash-*`
crates from the `scruple-money/scruple-mint` repository, pinned to a fixed
revision in `Cargo.lock`. `cargo fetch --locked` in `prepare()` clones that
repository (the build itself then runs `--frozen`, fully offline), so it needs
no extra `source=()` entry and the pinned revision keeps the build
reproducible. `git` itself is not required: cargo fetches git dependencies with
its bundled libgit2.

## Building locally

From `packaging/aur/scruple`:

```bash
# Build and install the package (asks for sudo to install via pacman)
makepkg -si

# Only build, no install
makepkg -f
```

After a version bump, refresh the checksum field:

```bash
updpkgsums
```

## Package contents

| Path | Source |
|---|---|
| `/usr/bin/scruple` | `target/release/scruple` |
| `/usr/bin/scruple-gui` | `target/release/scruple-gui` |
| `/usr/share/applications/money.scruple.wallet.desktop` | `packaging/flatpak/` in the release tarball |
| `/usr/share/metainfo/money.scruple.wallet.metainfo.xml` | `packaging/flatpak/` in the release tarball (CLI hint patched in `prepare()`) |
| `/usr/share/icons/hicolor/*/apps/money.scruple.wallet.*` | rendered from `assets/scruple-icon.svg` |

The `.desktop` and `.metainfo.xml` files are taken from the `packaging/flatpak/`
directory shipped in the `v0.1.1` release tarball, so they track upstream
instead of drifting from a vendored copy. The only change is the
Flatpak-specific `flatpak run --command=scruple money.scruple.wallet` hint in
the AppStream metadata, which `prepare()` rewords to the native `scruple`
command.

The binaries only hard-link `glibc`/`gcc-libs`; the windowing and OpenGL
libraries (`libglvnd`, `wayland`, `libxkbcommon`, `libxcb`, `libX11`, …) are
`dlopen`ed at runtime by `winit`/`glutin`, so they are declared as `depends`
for the GUI to be usable.

## Publishing to the AUR

`makepkg --printsrcinfo` regenerates `.SRCINFO` from the `PKGBUILD`; the AUR
rejects pushes that are missing it or that disagree with the `PKGBUILD`.

```bash
# 1. Regenerate metadata after any PKGBUILD change
makepkg --printsrcinfo > .SRCINFO

# 2. Push PKGBUILD and .SRCINFO to the AUR repo. Clone into a temp dir so the
#    nested working copy does not pollute this tree.
tmp="$(mktemp -d /tmp/aur-scruple.XXXXXX)"
git clone ssh://aur@aur.archlinux.org/scruple.git "$tmp/scruple"
cp PKGBUILD .SRCINFO "$tmp/scruple/"
git -C "$tmp/scruple" add PKGBUILD .SRCINFO
git -C "$tmp/scruple" commit -m "scruple <pkgver>-<pkgrel>"
git -C "$tmp/scruple" push
```

Requires an AUR account with an SSH key registered. For a new release, bump
`pkgver`, reset `pkgrel=1`, run `updpkgsums`, regenerate `.SRCINFO`, and push.
