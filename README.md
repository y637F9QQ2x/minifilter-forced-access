# Mini-Filter Forced-Access-Check Omission

A Binary Ninja research analyzer for Windows file-system mini-filter drivers. It visits every
`FltCreateFileEx`, `FltCreateFileEx2` and `IoCreateFileEx` re-open call site, reads the forced-access-check
controls supplied for it, and reports each site that sets neither one, annotated with the origin of the
opened name. That is the producer side of the CVE-2020-17136 (cldflt) bug class: a privileged component
re-opens a caller-influenced path in kernel mode with the access check skipped.

Two controls decide whether a kernel-mode re-open performs an access check against the caller's token:

- `IO_FORCE_ACCESS_CHECK` (`0x001`) in the `OperationFlags` / `Flags` argument (ntddk.h, ntifs.h), and
- `OBJ_FORCE_ACCESS_CHECK` (`0x400`) in the `Attributes` field of the `OBJECT_ATTRIBUTES` the call is given
  (ntdef.h).

If a site sets neither, the re-open runs with kernel authority and skips the check. The in-product scan reads
the `Options` / `Flags` argument of each call with the API's documented parameter count by position and
clears a site that sets `IO_FORCE_ACCESS_CHECK` there; it does not resolve `OBJECT_ATTRIBUTES`, so it reports
every other re-open call site it finds for review. It guesses the name origin only as IRP_MJ_CREATE, FSCTL or
undetermined from the containing function's signature and marks such an origin as guessed (see
Limitations). When the analysis core is given a per-argument mapping through the Python API
(`core.report.analyze`), it also separates a caller-influenced re-open (the name derives from an
IRP_MJ_CREATE or FSCTL request) from an internal one (a constant path) and clears a site whose
forced-access-check control is set, so the output is a ranked, per-call-site forced-access-check-omission
artifact.

## How it works

The analysis core is pure Python and consumes structured Binary Ninja analysis data, not raw bytes. The
mapping it accepts looks like:

```
{
  "filter_name": "cldflt.sys",
  "registered_minifilter": true,
  "create_sites": [
    {
      "addr": 4096,
      "api": "IoCreateFileEx",
      "function": "FsPreCreate",
      "flag_args": [0],
      "name_origin_reach": "irp_create"
    }
  ]
}
```

Per site the caller supplies the resolved `operation_flags` and `attributes` constants, whether each argument
was a resolved constant (`flags_resolved` / `attributes_resolved`), and the name-origin class from a bounded
backward reach (`irp_create`, `fsctl`, `internal` or `unknown`); a caller that guessed the origin instead of
tracing it sets `name_origin_guessed` to true, and the rationale then says so. A caller that cannot separate the two
arguments may instead supply a single pooled `flag_args` list; because a pooled list loses which constant
came from which argument, a forced-access-check bit in it cannot be attributed to the specific argument it
must occupy, so a pooled site is treated as unresolved and reported for manual confirmation rather than
cleared. The in-product command builds this mapping from the view's functions and High Level IL; a research
workflow can supply a deeper, more precise mapping to the same core.

## Installation

- Extension Manager: open `Plugins > Manage Extensions`, find this extension and install it.
- Manual: clone this repository into your user plugins folder (the folder shown by
  `Open Plugin Folder` in Binary Ninja).

## Usage

The commands live under `Plugins > Mini-Filter Forced-Access-Check Omission`:

- `Plugins > Mini-Filter Forced-Access-Check Omission > Scan for Omissions` scans the view for the three
  re-open APIs, reports the forced-access-check omissions and (optionally) comments each omission site.
- `Plugins > Mini-Filter Forced-Access-Check Omission > Show Last Report` reopens the report stored by the
  last scan.
- `Plugins > Mini-Filter Forced-Access-Check Omission > Remove [minifilter-fac] Comments` removes the
  comment lines this plugin added (other comment text is kept).

Each command runs in a cancellable background task.

## Settings

Under `Settings > Mini-Filter Forced-Access-Check Omission`:

- `minifilter_forced_access.annotate` (Comment omission sites): write a comment at each forced-access-check
  omission site so the findings are visible in the disassembly and HLIL views.
- `minifilter_forced_access.showReport` (Show report): open a Markdown report when a scan finishes.

## Limitations

- The in-product collector is best-effort. When a call has the API's documented parameter count (15 for
  `IoCreateFileEx` and `FltCreateFileEx`, 16 for `FltCreateFileEx2`), it reads the `Options` / `Flags`
  argument by position, and a constant there that sets `IO_FORCE_ACCESS_CHECK` clears the site. It does not
  resolve `OBJECT_ATTRIBUTES.Attributes`, so it reports every other `FltCreateFileEx`, `FltCreateFileEx2` and
  `IoCreateFileEx` call site it finds as an omission for manual confirmation, even when
  `OBJ_FORCE_ACCESS_CHECK` is set (the object attributes are shown as not resolved). When the parameter count
  differs (for example an untyped import), it falls back to one pooled list of the integer constants seen at
  the call; it cannot attribute those to an argument, so such a site shows its controls as not determined,
  with a warning in the report, and is never cleared.
- The in-product collector guesses the name origin (IRP_MJ_CREATE, FSCTL or undetermined) from the
  containing function's name or signature. Every mini-filter pre/post callback carries `FLT_CALLBACK_DATA`,
  so the guess can be wrong; a guessed origin is marked as guessed in the rationale and the comment, with a
  warning in the report. Only a supplied per-argument mapping (separate `operation_flags` and `attributes`,
  for example from a research workflow's data-flow analysis, passed to the core through the Python API) can
  clear a site on `OBJ_FORCE_ACCESS_CHECK` or classify a name origin as internal.
- Results depend on complete auto-analysis: a view whose functions or HLIL are missing yields no sites.
- The analysis identifies the three documented re-open APIs by symbol name, ignoring import decorations on
  imported symbols (an `__imp_` prefix, an `@IAT` suffix, a stdcall `@<bytes>` suffix and, together with the
  prefix or the stdcall suffix, an x86 leading underscore); any other symbol must carry the exact API name. A
  re-open reached only through a renamed or indirectly resolved import may be missed.

## Prior art

This plugin follows the public Windows Driver Kit headers (`fltkernel.h`, `ntddk.h`, `ntdef.h`) and the
public research on the CVE-2020-17136 bug class. No code from these projects is used; this implementation
follows the public specifications only, and this project is not affiliated with or endorsed by any of them.

- Driver Triage (<https://github.com/y637F9QQ2x/driver-triage>, this suite, MIT) is a Binary Ninja
  Windows-driver analyzer that recovers the WDM/WDF dispatch table, decodes IOCTLs and flags risky sinks,
  including `IoCreateFileEx`. This plugin is complementary and adds a per-call-site forced-access-check
  classification and name-origin annotation across `FltCreateFileEx`, `FltCreateFileEx2` and
  `IoCreateFileEx`.
- "Hunting for Bugs in Windows Mini-Filter Drivers"
  (<https://projectzero.google/2021/01/hunting-for-bugs-in-windows-mini-filter.html>) by James Forshaw
  (Google Project Zero) is the origin research for CVE-2020-17136 and the forced-access-check bug class; it
  links his IDA Pro filter-manager types header
  (<https://gist.github.com/tyranid/49d8a1b9e53bba4eac40df32e15d4a98>, no license stated). This plugin adds
  a Binary Ninja report of the producer-side flag-omission sites.
- NtObjectManager / sandbox-attacksurface-analysis-tools
  (<https://github.com/googleprojectzero/sandbox-attacksurface-analysis-tools>) by James Forshaw (Google
  Project Zero, Apache-2.0) enumerate mini-filters and filter instances at runtime. This plugin adds a static,
  offline view over Binary Ninja analysis data.
- Windows Driver Analyzer (<https://github.com/shareef12/driveranalyzer>, MIT) labels WDM IRP dispatch
  routines and finds IOCTLs. This plugin adds the mini-filter re-open forced-access-check classification.
- Driver Buddy Reloaded (<https://github.com/VoidSec/DriverBuddyReloaded>, PolyForm Noncommercial 1.0.0) is
  an IDA Pro WDM/WDF analyzer focused on IOCTL handlers. This plugin adds the mini-filter re-open
  forced-access-check classification for Binary Ninja.
- IOCTLance (<https://github.com/zeze-zeze/ioctlance>, GPL-3.0) is a symbolic-execution hunter for WDM IOCTL
  handlers; its GPL-3.0 code is not used. This plugin adds a static classification of mini-filter re-open
  call sites.
- Microsoft CodeQL for drivers (<https://github.com/microsoft/Windows-Driver-Developer-Supplemental-Tools>,
  MIT) and PREfast provide static analysis queries and rules for Windows drivers. This plugin adds a Binary
  Ninja report of mini-filter re-open sites and their forced-access-check flags.

## Development

Run the tests the way CI does, under CPython 3.10 to 3.13:

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/ -v
python -m coverage report
```

Core line and branch coverage must stay at or above 90 percent (`fail_under` enforces it).

Opt-in test environment variables (off by default):

| Variable | Effect |
|---|---|
| `MINIFILTER_FORCED_ACCESS_PERF` | Enable the opt-in clock bound in the fuzz test (the work runs either way). |
| `BN_PYTHON_API` | Point the API-conformance test at a specific Binary Ninja `python` directory. |

## License

MIT. Third-party notices for files bundled from other projects (test fixtures only) are kept next to them:
`.github/PROVENANCE.md` (GitHub Actions sample workflow) and `tests/fake_binaryninja/PROVENANCE.md` (the
offline Binary Ninja API stand-in, derived from the Binary Ninja Python API and not affiliated with or
endorsed by Vector 35). MIT, see [LICENSE](LICENSE).
