# gvs-manifest-audit

Audit npm tarballs, package directories, and `pnpm-lock.yaml` files for the
pnpm global-virtual-store version-path escape (CVE-2026-145650).

## Install

Python 3.8+ and the standard library only. No third-party packages.

```sh
python gvs_manifest_audit.py --help
```

## Usage

Inspect a tarball or a package directory. The tool rebuilds the GVS slot path
from the manifest's `name` and `version`, normalizes it lexically, and reports
whether the version segment escapes the store or the package directory.

```sh
python gvs_manifest_audit.py ./evil-pilot.tgz \
  --store-root /opt/pnpm-lab/gvs-pilot/gvs \
  --platform posix
```

```plain
name:      evil-pilot
version:   ../../../../../../tmp/PNPM-GVS-PILOT
platform:  posix
store:     /opt/pnpm-lab/gvs-pilot/gvs
slot:      /tmp/PNPM-GVS-PILOT/HASH
verdict:   ESCAPE_STORE
reasons:   path separator
```

Windows versions are simulated with `--platform windows`:

```sh
python gvs_manifest_audit.py ./evil-abs-win.tgz \
  --store-root 'F:/lab/gvs' \
  --platform windows
```

```plain
name:      evil-abs-win
version:   C:\PNPM-GVS-WIN-ABS
platform:  windows
store:     F:\lab\gvs
slot:      C:\PNPM-GVS-WIN-ABS\HASH
verdict:   ESCAPE_STORE
reasons:   path separator, drive absolute
```

Scan a lockfile for suspicious `version:` fields:

```sh
python gvs_manifest_audit.py ./pnpm-lock.yaml
```

```plain
./pnpm-lock.yaml:4: suspicious version '../../../../tmp/GVS-AUDIT'
```

`--json` prints the same data as JSON. The process exits 1 when it finds an
escape or a suspicious lockfile entry, 0 when the input is clean.

## Detection principle

pnpm 12.0.0–12.9.1 builds the GVS slot as:

```plain
<store>/<prefix><name>/<version>/<hash>
```

`<prefix>` is `@/` for unscoped packages and empty for `@scope/name`. The
version comes from the dependency manifest without path validation. The tool
reproduces that layout, normalizes `..` with `posixpath.normpath` or
`ntpath.normpath`, and compares the result to the store root and the package
directory:

- `ESCAPE_STORE`: the slot leaves the store root.
- `ESCAPE_PACKAGE`: the slot stays in the store but leaves the package
  directory (the `..` case).
- `OK`: the version is a single normal component.

The lockfile scan flags any `version:` value containing `..`, `/`, `\`, a
drive letter, or the exact `.`/`..` values.

## Limitations

- The tool does not run pnpm; it is a static path simulator, not a proof of
  exploitability on a specific machine.
- The hash is a placeholder (`HASH`); the real hash depends on the package
  graph and resolution.
- It checks the manifest version and lockfile `version:` fields, not package
  names or tar entry names.
- Windows results assume the store is on the same drive as the simulated
  path; cross-drive absolute versions are reported as `ESCAPE_STORE`.

## License

MIT. See `LICENSE`.
