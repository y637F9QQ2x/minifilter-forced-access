<!-- Copy of the real-file measurement record kept with the plugin, 2026-12-29. Local paths are shortened. -->

# minifilter-forced-access: released 1.0.2 on set A

## What was measured

- Released copy: tag 1.0.2, exported to `bn-measure/_released/minifilter-forced-access`. Orchestrator status row (`runs/factsA/_plan/orch_status.json`, plugins root `bn-measure/_released`): version 1.0.2, location `bn-measure/_released/minifilter-forced-access`, released_copy true, binaryninja not imported. The run script also checks that `minifilter_forced_access.__file__` is under the released root, that `__version__ == "1.0.2"`, and that the stand-in `binaryninja` it loads is the released fake (`FAKE is True`).
- Route A (bytes, no BN): pefile + capstone (`oracle/detect.py` sites, `oracle.py` linear constant tracking) give a per-argument mapping (`operation_flags`, `attributes`, `*_resolved`, origin `unknown`, function label `sub_<start>`). That mapping goes into the released `core.report.analyze`. The core is the released code; the extractor is not the plugin's. Rows: `runs/setA/minifilter-forced-access/<name>.json`.
- Route B (facts): `runs/factsA/<name>.json` (HLIL text of up to 60 subject functions, import xrefs). Each call's arguments were parsed from the HLIL text into a proxy view, and the released `bn_adapter.build_report` ran on it. A literal counts as a constant. A named variable with exactly one constant definition in the function's HLIL also counts as a constant (this approximates BN's ConstantValue). Anything else is undetermined. The facts carry no function prototypes, so the origin guess used names only. Rows: `<name>.B.json`; converted facts: `_facts_conv/<name>.json`.
- Answer keys: `answers/minifilter-forced-access/A/` did not exist before this run. It was built now with `oracle.py <pe>` (raw only). `B/` was built with `oracle.py <pe> _facts_conv/<name>.json`. Route A rows are scored against the mapping-path rule from the claims: omission iff neither bit is proven set; medium iff both arguments were resolved and the origin is unknown, else low. Route B rows are scored against the oracle's in-product expectation.
- Blind judge: a separate backward def-scan from each call instruction over capstone disassembly (`_scripts/mfa_judge.py`). It ran on all 86 sites in fixed order (selection order, then address) and did not look at the plugin's severity. Disagreements were checked by hand in the disassembly.
- Scripts: `runs/setA/minifilter-forced-access/_scripts/`. Judge output: `_judge.json`.

## Files (set A, all 12 selected)

| file | version | sha256 | A: sites/omissions sev, wall | B: sites/omissions sev, wall |
|---|---|---|---|---|
| bindflt.sys | 10.0.26100.10248 | 05c60b50d21b423b940d2e3dd1587954f2e70bf97a067742fe9d5900fbbddf14 | 11/11 {low 4, medium 7} 0.121s | not run (no facts) |
| luafv.sys | 10.0.26100.10248 | 119b17347065cbae78c00428cb12bf2b8b046f0e4ad126757d55263b2e501500 | 24/12 {medium 10, low 2} 0.129s | 22/11 {low 11} 0.164s, 2 sites without HLIL facts |
| UnionFS.sys | 10.0.26100.10068 | bf4532629ed8d0cc880e7fc7e7eaa7f66b5040715a4f15b066634baa2a18e489 | 16/16 {medium 13, low 3} 0.157s | not run (no facts) |
| WdFilter.sys | 4.18.25080.5 | 653eb082c2820cee7c7043af89362ed343ce61e9615fc7f0b3ca7ec025d64aba | 2/2 {low 2} 0.207s | not run (no facts) |
| wesp.sys | 0.1.0.0 | c47b65541927a16edd7ae58af13c6a92674ae36a6a55bb9e1162961900c0e674 | 1/1 {low 1} 0.223s | not run (no facts) |
| fltMgr.sys | 10.0.26100.9974 | 5afe3647c4903af4f5d49cad57ee89bb136ab8f44d10db81fa95f85600e85dd8 | 14/14 {low 13, medium 1} 0.194s | not run (no facts) |
| clfs.sys | 10.0.26100.10248 | c2d3b3321fdaf1a982189f19c03d7de77da46c700986d7e32d6e6f71084b1e06 | 3/2 {low 2} 0.109s | 2/2 {low 2} 0.032s, 1 site without HLIL facts |
| dfsc.sys | 10.0.26100.10248 | 40e463a075e4078114237ea2dae318845f893f7cb5f146a208c6aefaafeb5461 | 1/1 {medium 1} 0.044s | 1/1 {low 1} 0.021s |
| srv2.sys | 10.0.26100.10248 | 5a653a6c700393626bad6c96e87653cad9266a8dadb95aa4726c19425fd95419 | 6/4 {low 3, medium 1} 0.170s | 6/4 {low 4} 1.601s |
| vhdmp.sys | 10.0.26100.10248 | f8c6bbb153263f73182022294abbc0d44f2a13a6a41ec628d06c310730f9d3bb | 4/2 {low 2} 0.293s | not run (no facts) |
| globmerger.sys | n/a | 7ed0d73634424e1dc7b2769fa696c7e94f8cfb8d1878d53436db4318cb77d7cb | 3/0 0.024s | not run (no facts) |
| pvhdparser.sys | 10.0.26100.1150 | 07c54dc7bb067672ceff5d37744d041f23cf5b2cc634c88a32017f149bf5d85c | 1/0 0.024s | 1/0 0.074s |

Route B ran on 5 of 12 files (clfs, dfsc, luafv, pvhdparser, srv2). Not run (no facts): bindflt, UnionFS, WdFilter, wesp, fltMgr, vhdmp, globmerger. Sites not run because the facts have no HLIL for them: luafv 0x14001914c (LuafvCreateStoreRootPathWorker), luafv 0x140021b68 (LuafvCreateUserStorePath), and one clfs site. In every facts file the sha256 matches the file's bytes.

No run crashed, hung or returned empty. Every report's site_count matches len(sites), and omission_count matches len(omissions), the severity_counts sum and the omits_both count.

## Before-numbers (M5)

| measure | route A (86 sites) | route B (32 sites with facts) |
|---|---|---|
| right rows / total | 86/86 (100%) | 31/32 (96.9%) |
| omission rows | 65/65 | 17/18 (94.4%) |
| cleared (info) rows | 21/21 | 14/14 |
| by severity | medium 33/33, low 32/32, info 21/21 | low 17/18, info 14/14 (no medium: the facts have no prototypes) |
| required places found | 86/86 | 32/32 (3 more sites not run, no facts) |
| documented cases found | 48/49 overall (98.0%) | the one miss is in B |
| undecided share | 26/86 sites with Options/Flags unresolved by the byte extractor (30.2%); 25/86 also have OBJECT_ATTRIBUTES unresolved | 2/32 sites with Flags undetermined (6.3%); OBJECT_ATTRIBUTES is never resolved in-product (32/32) |
| blind judge (backward scan) | 86/86 | 30/32; both disagreements checked in the disassembly (below) |

Documented cases (49): IO_FORCE clears the site (route A 21 of 21; in-product route B 13 of 14); the all-cleared summary on globmerger and pvhdparser (2 of 2); the FltRegisterFilter warning matches the imports (12 of 12). Set A exercised OBJ_FORCE_ACCESS_CHECK clearing through the mapping at 0 sites, because OBJECT_ATTRIBUTES.Attributes is 0x240, 0x200 or unresolved at every site and 0x400 is clear in each known value. Set A has 0 pooled sites.

Route B fidelity: of the 32 sites, the Flags/Options value came from an HLIL literal at 23, from a single-definition named variable at 7 (`Flags = 1` and similar) and was undetermined at 2. At the 27 sites where both the raw bytes and the facts gave a constant, they agree on all 27. Hand spot-checks in capstone: luafv 0x14001571d stores 0x901 through `mov dword [rax-0x78]`, which is `[rsp+0x70]` after 3 pushes and `sub rsp, 0xd0`. luafv 0x14001acf5 stores eax, which is 0x901 at 0x14001ac77 or 0x905 at 0x14001b050 (`jmp 0x14001ac91`).

## Pass / fail per criterion

| criterion | result |
|---|---|
| >=95% right among the highest-severity rows | A: PASS (medium 33/33). B: FAIL (highest present is low, 17/18 = 94.4%) |
| >=85% right among all rows | PASS (A 100%, B 96.9%) |
| >=85% of required places | PASS (A 86/86, B 32/32) |
| >=80% of documented cases | PASS (48/49) |
| no crash, hang, silent cut or wrong count | PASS |
| >=5 of the top 20 worth following up, and the plugin shows something plain views do not | PARTIAL: 6 of 20 worth following up, but plain views show the same sites |
| every README.md / plugin.json sentence true on real files | FAIL (1 sentence, see below; plausible, real BN not run) |

## Defects with file and row

1. luafv.sys 0x14001acf5 (FltCreateFileEx2, LuafvReadAndCacheSecurityDescriptor). Flags is 0x901 on one path and 0x905 on the other; both set IO_FORCE_ACCESS_CHECK. The in-product scan accepts only a single ConstantValue, so it reports an omission ("low", rationale "Neither forced-access-check control is set ... neither the flags nor the name origin could be resolved"). The rationale is literally false and the site should be cleared. Seen on the facts proxy (multi-definition variable). Real BN would likely give InSetOfValues here, which `_const_of` rejects. Not verified in a live BN.
2. The origin guess is untested in practice: the facts have no prototypes, so route B produced no medium rows. Real BN prototypes that carry PFLT_CALLBACK_DATA would turn many of these rows into "irp_create (guessed)" medium rows. Not measured.
3. Severity high is unreachable in-product, and OBJ_FORCE clearing is unexercised on set A (no site sets 0x400). This confirms the claims reading, on real files.
4. Answer-key note, not a plugin defect: the oracle's raw tracking (and so the route A input) misses luafv 0x14001571d, where Flags 0x901 is stored through the `rax` alias of the entry rsp. Route A therefore reports that site as an unresolved omission. In-product route B clears it correctly from the HLIL literal.

## Auditor read of the top 20 rows

Ranking: route A, medium first, then selection order. Names come from cdb `ln` against the PDBs.

- bindflt: 7 rows (BfSetupEnumerationContexts, BfWalkMappingTree x2, BfpGeneratePreCreateNormalizedName, BfGetInstanceFromFileObject, BfConvertContainerRootIdToShortNames, BfNormalizeNameComponentExCallback).
- luafv: 10 rows.
- UnionFS: 3 rows (UfsEnumSource::AllocAndInit x2, GeneratePreCreateNormalizedName).

All 20 really set neither control (flags 0x0, 0x100, 0x800 or 0x900; attributes 0x200 or 0x240).

Worth following up: 6, the pre-create name and enumeration paths where the opened name may come from the request:
- bindflt 0x140016cd7, 0x14001ca1c, 0x140025929
- UnionFS 0x140013a48, 0x1400246fa
- luafv 0x140015520 (LuafvCopyShortName)

The rest open layer, mapping or store paths the filter builds itself.

Plain imports and xrefs list exactly the same call sites just as fast. The in-product scan adds only the cleared/uncleared split by the Flags position (14 of 32 in route B cleared), which a reader of each HLIL call would also see. It does not resolve OBJECT_ATTRIBUTES or trace origins. Its added value is modest.

## readme_untrue

- plugin.json 1.0.2 longdescription, "Finds mini-filter file re-open call sites that skip the kernel access check": luafv 0x14001acf5 sets IO_FORCE_ACCESS_CHECK on every path but is reported. Plausible; it depends on the real BN value set, and a live BN was not run.

All other checkable README sentences held on set A:
- Lists every call site: true for all faceted sites.
- Clears on a constant 0x1 at the documented position: true at 13 of 13 single-constant sites.
- Reports every other site for manual confirmation: true.
- Does not resolve OBJECT_ATTRIBUTES: true.
- FltRegisterFilter warning: true, 12 of 12.

Not testable on set A: OBJ_FORCE clearing through the mapping, pooled sites, x86 decorations.

## Weak point status

Not applicable: minifilter-forced-access is not one of the listed weak points.

## Set B decision

Independent deciding run, 2026-12-29. Released = tag 1.0.2 (`git archive 1.0.2` exported to `bn-measure/_decideB/minifilter-forced-access/released`). Fixed = checkout HEAD e82c4b3 ("Document that only a single-constant Flags value clears a site"). `git diff 1.0.2 HEAD -- minifilter_forced_access/` changes only docstrings and comments; e82c4b3 touches only README.md and the plugin.json longdescription. Both report `__version__` 1.0.2.

Run: `_decideB/minifilter-forced-access/_scripts/mfa_decideB.py <root> <label>` (python -I -B, Qt vars cleared, Qt-name grep clean). Route A: oracle detect + raw constant tracking -> per-argument mapping -> pure `core.report.analyze`. The core was imported before any stand-in and `binaryninja` was not in `sys.modules`. Route B: factsB HLIL text -> proxy view (same converter as set A) -> `bn_adapter.build_report`, run against each root's own `tests/fake_binaryninja` (asserted `FAKE is True`, file under that root). No non-fake `binaryninja` module was loaded. The answer keys come from the frozen `oracle.py` (route A raw only; route B on the same converted facts) -> `_decideB/minifilter-forced-access/answers/{A,B}/`. Scoring and the blind backward-scan judge (set A `mfa_judge.judge_site`): `_scripts/mfa_scoreB.py` -> `_score.json`. Rows: `released_out/`, `fixed_out/`.

Released and fixed produced identical rows. Every A/B JSON is byte-equal apart from timing and root path.

### Files (set B, 12 selected)

| file | version | sha256 | A sites/omissions | B (facts) |
|---|---|---|---|---|
| cldflt.sys | 10.0.19041.870 | 8ce43ac9f01315f5f14cb1a8321db8c9172b547b2c5f7da40911d2a2976a5162 | 13/13 {medium 13} | not run (no facts) |
| cldflt.sys | 10.0.26100.10248 | 9a836e8ddb9778664a75ebcf9abccb0a6c129a8c861234b922826b87c3c0d47d | 13/13 {medium 13} | 13/13 {low 13} |
| prjflt.sys | 10.0.26100.6899 | 185bab380ff59a6ebad6551af33abfa4e00ab37049ac9515c686b6e0f88d0f27 | 16/13 {medium 8, low 5} | 15/9 {low 9}, 1 site without HLIL facts (0x14003012d PrjfOpenReparsePoint) |
| wcifs.sys | 10.0.26100.10068 | dc91a623c0d608e6f304eb809489e0e6767e24d6355af15c29253f86d32ec3f0 | 21/21 {medium 17, low 4} | not run (no facts) |
| wof.sys | 10.0.26100.10248 | c5c097dcafcadda947a7509fd1ee5bd35f5fab4b8dc88eba823eb3f1626e2608 | 11/10 {medium 9, low 1} | 11/10 {low 10} |
| bfs.sys | 10.0.26100.10248 | 5b7fbeea4d94512c67ba4125d8f168b2a6a5b891c3a8a104dead3ece39dbf434 | 6/4 {medium 3, low 1} | not run (no facts) |
| AppVStrm.sys | 10.0.26100.10248 | 52372d49130dc30996f0e20502869ab8530548d1c1dad90e4c6024858cdc67c8 | 4/4 {medium 2, low 2} | not run (no facts) |
| AppvVfs.sys | 10.0.26100.10248 | 81f5afbc183c1c16c0f43f44ed3500ed1a2490cb38078021b3b35de10e88c3e5 | 5/5 {medium 2, low 3} | not run (no facts) |
| fileinfo.sys | 10.0.26100.1150 | 56b772ac11842c2d1bb5f13bbf24f84ea51aad78dff8ccc26fb64e4b2b73f85e | 2/2 {low 2} | 2/2 {low 2} |
| wimmount.sys | 10.0.26100.10248 | d2fa30a2770fd24cbf1d982e127a91c47a8230613fc601450964da87e8fd048c | 1/1 {low 1} | not run (no facts) |
| afd.sys | 10.0.26100.10248 | 054824089e83bbf0a44f06f7582a44c337ba854b173b8b0cab2f3f30993fcaa5 | 2/2 {low 2} | 2/2 {low 2} |
| ntoskrnl.exe | 10.0.26100.10248 | 179155e59720732fe7f6fe7ca7e2d2d96c5c0eee57dc545218b6de2401e65f25 | 4/4 {low 4} | not run (no facts) |

Route B ran on 5 of 12 files: cldflt 26100, prjflt, wof, fileinfo, afd. In every facts file the sha256 matches the file's bytes. There were 0 facts/raw constant disagreements in the B answer keys.

### Released vs fixed (identical)

| measure | released 1.0.2 | fixed HEAD |
|---|---|---|
| right rows, route A | 98/98 (medium 67/67, low 25/25, info 6/6) | 98/98 (same) |
| right rows, route B | 43/43 (low 36/36, info 7/7) | 43/43 (same) |
| highest-severity rows right | A medium 67/67; B low (highest present) 36/36 | same |
| required places | A 98/98; B 43/44 (1 facts gap) | same |
| documented cases | 26/26 (IO_FORCE clears A 4/4 and B 7/7; OBJ_FORCE clears via the mapping 3/3, at bfs 0x1400092c3 and 0x14000d1ed (attrs 0x600) and prjflt 0x1400262a1 (0x640); FltRegisterFilter warning 12/12; all-cleared summary 0/0, not applicable) | 26/26 |
| count consistency | 17/17 reports | 17/17 |
| crash / hang | 0 / 0 | 0 / 0 |
| blind backward judge (route A verdict) | 98/98 | 98/98 |
| top 20 worth following up | 7/20 | 7/20 |

Top 20 = route A medium rows, in selection order: all 13 cldflt 19041 rows, then the first 7 cldflt 26100 rows. The 19041 function names are from the PDB and the 26100 names from the facts file. Worth following up, judged by function name only (not traced):

- 19041: HsmpOpCreatePlaceholders x2 (the CVE-2020-17136 function), HsmFltPreSetRenameInformation, HsmFltProcessSetPinState, HsmiCreateEnsureDirectoryFullyPopulated.
- 26100: HsmiCreateEnsureDirectoryFullyPopulated, HsmFltProcessSetPinState.

The rest are property-stream, sync-root and instance-context opens the filter builds itself. In each of these 20 rows Flags is 0x0, 0x800 or 0x840 and Attributes is 0x200 or 0x240.

On set B the in-product route cleared 7 of 43 sites by Flags and attached a name-based origin guess to the rest; its site list matches the import xrefs.

### Weak point (set A defect 1: multi-path Flags with every path setting 0x1)

Not reproduced on set B. The only multi-definition Flags/Options operand among the 43 in-product sites is afd 0x140069077 (WskTdiCreateAO). There Options comes from `*(arg1 + 0x4a)`, not a constant, and the site is correctly reported as unresolved. The fix did not change this behaviour; it documents it: the README Limitations bullet and the plugin.json "single constant" wording.

### Pass line, fixed version on set B

- >=95% highest-severity right: PASS (67/67; 36/36).
- >=85% all rows right: PASS (98/98; 43/43).
- >=85% required places: PASS (98/98; 43/44).
- >=80% documented cases: PASS (26/26).
- No crash, hang, silent cut or wrong count: PASS (17/17). The 1 prjflt site is a facts gap, listed in no_facts_sites.
- >=5 of the top 20 worth following up and shows something plain views do not: PARTIAL. 7/20 are worth following up, but the sites are the same as the xrefs and the added value is modest. The fixed README now says this itself.
- Every README.md / plugin.json sentence true on set B: fixed: PASS on the run sites. Released: the 1.0.2 longdescription "Finds ... re-open call sites that skip the kernel access check" would be false at bfs 0x1400092c3 and 0x14000d1ed (OBJ_FORCE set, flags 0x0). The in-product scan never resolves OBJECT_ATTRIBUTES, so it would report them. This is inferred from the code path; bfs has no facts, so it was not run in-product.

The verdict is reduced. Behaviour is unchanged, the claims were narrowed to what holds, and with that wording every criterion passes except the added-value half of the top-20 criterion.

Not verified on set B: a live Binary Ninja (real HLIL value sets, prototypes and so medium origin guesses in-product); the 7 set B files without facts in-product; the 1 prjflt site without HLIL; the top-20 follow-up judgement beyond function names.

## Final record summary (2026-12-29)

Finalized from this record and the run, fix and decide outputs on disk. No new measurement was run for this summary; anything not on disk is marked not measured.

| record part | where |
|---|---|
| before numbers, set A, released version | sections "Before-numbers (M5)" and "Auditor read of the top 20 rows" |
| after numbers, set A, fixed version | not measured (only the released version ran on set A) |
| after numbers, set B, released and fixed | section "Set B decision" and its four subsections |
| files with sha256 | the two file tables (12 distinct sha256 values each) |
| fix applied | the README.md and plugin.json change measured as e82c4b3 (10 insertions and 2 deletions; that local commit was later folded into the commit that adds this record), named FIXED in the set B section |
| open items | set A "Defects with file and row" items 1 and 2, set A "readme_untrue", the set B pass line and the set B not-verified paragraph |

Of the file-table rows, 16 have no facts file, so route B did not run on them.
