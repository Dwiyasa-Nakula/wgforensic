# Storage review: 4 November 2026

The user asked to clean stale evidence, snapshots, and test results while keeping the latest demonstrable case. **No file was deleted in this review.** Automatic approval review rejected the proposed deletion of the rebuilt sparse root-LV working image because this session cannot obtain the required filesystem approval.

| Item | Measured size / state | Decision |
| --- | --- | --- |
| `vm-data/disk-images/ubuntu-offline-20261030-155319-root-lv.img` | 130,992,308,224-byte logical sparse file; **18,982,436,864 bytes allocated** on NTFS. Rebuilt 3 November from the retained VDI for native filesystem checks. | **Cleanup candidate.** Its derivation manifest, selected extracted files, native logs and source VDI are retained. |
| Latest VDI, `ubuntu-offline-20261030-155319.vdi` | 19,760,414,720 bytes. | Keep as the latest offline disk evidence. |
| Latest VM core, `ubuntu-vmcore.elf` | 4,317,911,596 bytes. | Keep as the only retained memory source for the static-key recovery result. |
| `results/ubuntu-offline-disk-20261030-155319/filesystem-listing.txt` | 237,118,480 bytes. | Keep because the disk findings and native inode-path review cite this listing. |
| Other `results/` content | About 1 MB after excluding the listing. Includes current unit-test log, failed-run history, packet comparisons, native integrity checks, case reports and manifests. | Keep; these are distinct results and occupy little space. |
| Older `vm-data/` pilot bundles | Each small; the largest older installation triage bundle is about 3.1 MB. Some old directories are empty after the 30 October cleanup. | Keep linked source records and manifests for provenance. |
| VirtualBox `Snapshots` | The source VM `.vbox` names a snapshot folder, but that folder is absent and the `.vbox` has no snapshot entries or differencing-disk chain. | No snapshot to delete. Leave the live source VM in Downloads untouched. |

The earlier cleanup is recorded in [storage-cleanup.json](storage-cleanup.json). Its six older large originals were already removed. The retained [test log](../results/unit-tests-20261104.log) records 21 tests: 20 passed and one skipped.

## Local cleanup command

Run this from the project folder in your own Windows PowerShell terminal. The dry run has already passed in the assistant session:

```powershell
& '.\scripts\Clean-RebuiltRootView.ps1' -WhatIf
& '.\scripts\Clean-RebuiltRootView.ps1'
```

The [script](../scripts/Clean-RebuiltRootView.ps1) targets **only** the exact rebuilt root-LV `.img`. Before deleting, it checks the workspace path and reparse points, derived-view manifest, retained VDI/core sizes against acquisition manifests, and the presence of the latest PCAP, live manifest, restricted key export, filesystem check and test log. A successful run writes `docs/storage-cleanup-20261104.json` with the observed free-space change. It does not touch the source VM, latest VDI/core, extracted files, reports or test results.

To rebuild the working image later for another read-only filesystem check:

```powershell
python '.\scripts\materialize_root_lv.py' '.\vm-data\disk-images\ubuntu-offline-20261030-155319.vdi' '.\vm-data\disk-images\ubuntu-offline-20261030-155319-root-lv.img'
```

Allow about 19 GiB physical space for the rebuilt sparse view. Its large logical length is not the physical storage consumption.
