# Mini-Filter Forced-Access-Check Omission

A Binary Ninja research analyzer for Windows file-system mini-filter drivers. It lists every
`FltCreateFileEx`, `FltCreateFileEx2` and `IoCreateFileEx` re-open call site in the view, each annotated with
the origin of the opened name, for review. It is meant for reviewing the producer side of the CVE-2020-17136
(cldflt) bug class, in which a privileged component re-opens a caller-influenced path in kernel mode without
the access check. It does not detect that CVE or prove an omission: a reported site is a re-open call the scan
could not clear. On the drivers measured, most reported sites (judged by function name) opened paths the
filter builds itself.

Two controls decide whether a kernel-mode re-open performs an access check against the caller's token:

- `IO_FORCE_ACCESS_CHECK` (`0x001`) in the `OperationFlags` / `Flags` argument (ntddk.h, ntifs.h).
- `OBJ_FORCE_ACCESS_CHECK` (`0x400`) in the `Attributes` field of the `OBJECT_ATTRIBUTES` the call is given
  (ntdef.h).

A re-open that sets neither runs with kernel authority and skips the check. The in-product scan reports every
re-open call site for review (see Limitations); it reads the `Options` / `Flags` argument by position and
clears a site whose argument there is a single constant that sets `IO_FORCE_ACCESS_CHECK`, but it does not
resolve `OBJECT_ATTRIBUTES`. Given a
per-argument mapping through the Python API (`core.report.analyze`), the core also clears a site whose
forced-access-check control is set and separates a caller-influenced re-open (the name derives from an
IRP_MJ_CREATE or FSCTL request) from an internal one (a constant path). The report lists the omission sites
ranked by severity, one row per collected call; in the in-product scan one call site can be collected more
than once (see Limitations).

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
tracing it sets `name_origin_guessed` to true, and the rationale then says so. A caller that cannot separate
the two arguments may instead supply a single pooled `flag_args` list. A pooled list loses which constant came
from which argument, so a forced-access-check bit in it cannot be tied to the argument it must occupy; the
core treats such a site as unresolved and reports it for manual confirmation instead of clearing it. The
in-product command builds this mapping from the view's functions and High Level IL. A caller that resolves the
`OperationFlags` / `Flags` and `OBJECT_ATTRIBUTES.Attributes` arguments separately (for example with its own
data-flow analysis) can pass that per-argument mapping to the same core.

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
  differs (for example an untyped import), it falls back to a single pooled list of the integer constants at
  the call, and such a site shows its controls as not determined, with a warning in the report, and is never
  cleared (see How it works).
- Only a single constant clears a site. When the `Options` / `Flags` argument takes different values on
  different paths (for example `0x901` on one path and `0x905` on another), the site is reported as an
  omission for manual confirmation even when every value sets `IO_FORCE_ACCESS_CHECK`, and its rationale then
  says the flags could not be resolved.
- The in-product scan lists the same call sites as the import cross-references of the three APIs. What it adds
  is the per-site `IO_FORCE_ACCESS_CHECK` clearing and the guessed origin; it does not trace where the opened
  name comes from, so deciding which reported sites re-open a caller-influenced path remains manual review.
- The in-product collector guesses the name origin (IRP_MJ_CREATE, FSCTL or undetermined) from the
  containing function's name or signature. Every mini-filter pre/post callback carries `FLT_CALLBACK_DATA`,
  so the guess can be wrong; a guessed origin is marked as guessed in the rationale and the comment, with a
  warning in the report. Only a supplied per-argument mapping (separate `operation_flags` and `attributes`,
  for example from the caller's own data-flow analysis, passed to the core through the Python API) can clear a
  site on `OBJ_FORCE_ACCESS_CHECK` or classify a name origin as internal.
- Results depend on complete auto-analysis: a view whose functions or HLIL are missing yields no sites.
- The analysis identifies the three documented re-open APIs by symbol name, ignoring import decorations on
  imported symbols (an `__imp_` prefix, an `@IAT` suffix, a stdcall `@<bytes>` suffix and, together with the
  prefix or the stdcall suffix, an x86 leading underscore); any other symbol must carry the exact API name. A
  re-open reached only through a renamed or indirectly resolved import may be missed.
- Measured in Binary Ninja on one real driver (cldflt.sys 10.0.26100.6725, x64): every one of its 12 distinct
  re-open call sites was found and given the right verdict, but the scan emitted 87 rows for them (a call is
  collected once per enclosing HLIL statement), so the row and omission counts in the summary were 87, not 12.
  Count distinct call addresses when reading the report. At 3 of the 12 sites the `Flags` argument was shown
  as not resolved although the instruction bytes store a constant there (`0x800`, `0x840`, `0x0`; none sets
  `IO_FORCE_ACCESS_CHECK`). The origin guess gave no `IRP_MJ_CREATE` or FSCTL origin on that driver, so every
  row was low severity. Other drivers were measured only through an emulation of the collector on decompiler
  text, and non-x64 drivers were not tested.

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

Third-party notices for the two files copied or derived from other projects are kept next to them:
`.github/PROVENANCE.md` (GitHub Actions sample workflow) and `tests/fake_binaryninja/PROVENANCE.md` (the
offline Binary Ninja API stand-in, derived from the Binary Ninja Python API and not affiliated with or
endorsed by Vector 35). MIT, see [LICENSE](LICENSE).
