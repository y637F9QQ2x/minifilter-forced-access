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

If a site sets neither, the re-open runs with kernel authority and skips the check. The analysis separates
a caller-influenced re-open (the name derives from an IRP_MJ_CREATE or FSCTL request) from a safe internal
one (a constant path), so the output is a ranked, per-call-site forced-access-check-omission artifact rather
than a flat list.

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
backward reach (`irp_create`, `fsctl`, `internal` or `unknown`). A caller that cannot separate the two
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

- The in-product collector is best-effort: it reads the integer constants it can see at a call and guesses
  the name origin from the containing function's signature. The `OBJECT_ATTRIBUTES.Attributes` constant and
  a precise FileName backward reach are usually not statically resolvable from the call alone, so a site with
  no readable forced-access-check bit is reported as an omission with the object attributes marked
  unresolved. Supply a deeper mapping (for example from a research workflow's data-flow analysis) for a
  precise verdict.
- Results depend on complete auto-analysis: a view whose functions or HLIL are missing yields no sites.
- The analysis identifies the three documented re-open APIs by symbol name; a re-open reached only through a
  renamed or indirectly resolved import may be missed.

## Prior art

This plugin follows the public Windows Driver Kit headers (`fltkernel.h`, `ntddk.h`, `ntdef.h`) and the
public research on the CVE-2020-17136 bug class. No code from these projects is used; this implementation
follows the public specifications only, and this project is not affiliated with or endorsed by any of them.

- Driver Triage (this suite, MIT) is a Binary Ninja Windows-driver analyzer that recovers the WDM/WDF
  dispatch table, decodes IOCTLs and flags risky sinks. It lists `IoCreateFileEx` as a single risk sink and
  does not analyse mini-filter `FltCreateFile*` forced-access-check flags; this plugin is complementary and
  adds the flag-omission classification and name-origin annotation across all three re-open APIs.
- "Hunting for bugs in Windows mini-filter drivers" and the filter-manager types header by James Forshaw
  (Google Project Zero) are the origin research for CVE-2020-17136 and the forced-access-check bug class;
  the hunt was manual and the released artifact is an IDA Pro types header that labels structures. This
  plugin automates the producer-side flag-omission classification as a named artifact.
- NtObjectManager / sandbox-attacksurface-analysis-tools by James Forshaw (Google Project Zero, Apache-2.0)
  enumerate mini-filters and filter instances at runtime; this plugin is static and offline over supplied
  Binary Ninja data.
- Windows Driver Analyzer (<https://github.com/shareef12/driveranalyzer>, MIT) labels WDM IRP dispatch
  routines and finds IOCTLs; it has no mini-filter model and no forced-access-check analysis.
- Driver Buddy Reloaded (<https://github.com/VoidSec/DriverBuddyReloaded>, PolyForm Noncommercial 1.0.0) is
  an IDA Pro WDM/WDF analyzer focused on IOCTL handlers, not the mini-filter re-open omission.
- IOCTLance (<https://github.com/zeze-zeze/ioctlance>, GPL-3.0) is a symbolic-execution hunter for WDM IOCTL
  handlers; a different surface and approach, and its GPL-3.0 code is not used.
- Microsoft CodeQL for drivers and PREfast (CodeQL queries: MIT) cover the consumer side of the access-check
  question; no published query implements the `FltCreateFileEx` forced-access-check-omission check.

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
