# Live, memory, and post-mortem collection

These are distinct evidence sources. **Live collection** observes a running system and changes its state. **Post-mortem** analysis reads an offline disk copy. A memory image captures physical RAM at one point in time; it is neither a disk image nor a guarantee that WireGuard session keys can be recovered.

## Linux VM

The newest [Ubuntu VDI checkpoint](../results/ubuntu-offline-disk-20261030-155319/pilot-findings.md) is post-mortem: [Acquire-UbuntuDisk.ps1](../scripts/Acquire-UbuntuDisk.ps1) copied its VDI under an exclusive read lock after the user's shutdown step, and `wgforensic analyze --root` parsed selected extracted files. Preserve this newest VDI and acquisition manifest. The older VDI and sparse working views were removed at the user's request; [storage-cleanup.json](storage-cleanup.json) records execution. See the root [tutorial](../README.md) for the retained evidence and rebuild commands.

For a live snapshot from the running Ubuntu VM, use PowerShell in the project folder:

```powershell
$UbuntuVmIp = Read-Host 'Ubuntu VM SSH IP address'
& '.\scripts\Get-UbuntuLive.ps1' -VmHost $UbuntuVmIp
```

This uploads [Collect-LinuxLive.sh](../scripts/Collect-LinuxLive.sh), runs it with `sudo`, and copies `vm-data/wg-live-<timestamp>/` back. It records `wg` public keys, peers' endpoints, handshake timestamps, transfer counters, interface addresses, routes, UDP sockets, and relevant boot journal lines. It also checks named Linux network namespaces, including the pilot's `wf-c-*` and `wf-s-*` namespaces, and collects WireGuard runtime state inside them when present. It never requests `wg show ... dump`, which would expose an interface private key. The transfer step changes ownership of the root-created evidence bundle to the SSH account, preserves file modification times, and verifies each copied file against the collector's SHA-256 manifest. This changes the remote files' ctime; `transfer.json` records the operation. Interface addresses distinguish a WireGuard tunnel address from the host's Ethernet/Wi-Fi address; they do **not** establish the public source address beyond NAT. Use an outer-network PCAP for the observed source/destination IPs.

If a collection completed but `scp` could not read the root-owned remote directory, recover that existing run without collecting again:

```powershell
& '.\scripts\Get-UbuntuLive.ps1' -VmHost $UbuntuVmIp -CopyOnly -ExistingRun 20261030-222708
```

The recovered copy goes to `vm-data/preserved/wg-live-20261030-222708/`. The prior incomplete local directory remains separate. The command requires the VM's `/tmp/wg-live-20261030-222708` folder to still exist; a reboot or `/tmp` cleanup can remove it.

For a running VirtualBox VM, the easiest guest-memory checkpoint uses [Capture-UbuntuVmCore.ps1](../scripts/Capture-UbuntuVmCore.ps1) from the Windows host:

```powershell
& '.\scripts\Capture-UbuntuVmCore.ps1'
```

It calls VirtualBox `debugvm ... dumpvmcore` and hashes the resulting **ELF VM core**. The VM must be registered in the Windows account running PowerShell and be in the `running` state. This is a host-side memory capture; it does not run acquisition code inside Ubuntu. The core is not a raw LiME image. The general `wgforensic` case parser does not decode it; the targeted scanner below examines known WireGuard static identities. [Oracle's VirtualBox command reference](https://docs.oracle.com/en/virtualization/virtualbox/7.1/user/vboxmanage.html) documents the command and ELF format.

To capture the **synthetic tunnel while it is active**, use two PowerShell windows. In window A start a fresh network pilot and keep it open for five minutes:

```powershell
& '.\scripts\Get-UbuntuPilot.ps1' -VmHost $UbuntuVmIp -NetworkLab -HoldSeconds 300
```

When window A prints `MEMORY_CAPTURE_WINDOW_OPEN`, immediately run `& '.\scripts\Capture-UbuntuVmCore.ps1'` in window B. Optionally run `Get-UbuntuLive.ps1` in window B as well. Wait for window A to finish and copy its PCAP/ground truth. Link the core and PCAP by their acquisition timestamps. The October core has been analyzed by the targeted scanner below; other runs need their own verification.

### Analyze the preserved October core

From the project root, use [analyze-vbox-wg-memory.py](../scripts/analyze-vbox-wg-memory.py) with the core, acquisition manifest, pilot ground truth and live-state bundle. The complete command and [redacted results](../results/memory-analysis-20261030-223841/findings.md) are in the README. The scanner parses ELF `PT_LOAD` ranges, checks the core hash, finds expected raw public keys, and validates adjacent 32-byte private scalars by deriving their public keys. Its normal JSON output omits private values.

For this one lab core, both peers' **effective static WireGuard private scalars** were recovered. The [restricted local export](../vm-data/recovered-secrets-20261030-223841/wireguard-static-private-keys.json) is for authorized inspection; keep it out of reports and submissions. These are not session keys or Rosenpass PSKs, and a static key alone does not decrypt past transport packets. The core finished before the pilot's second handshake, so do not present the core and later live state as simultaneous session evidence.

For a guest-side physical-memory image instead, first place a trusted, executable [Microsoft AVML](https://github.com/microsoft/avml) binary at `/usr/local/bin/avml` on the VM. Record and verify its download hash independently. Then run:

```powershell
& '.\scripts\Get-UbuntuLive.ps1' -VmHost $UbuntuVmIp -CaptureMemory -AvmlRemotePath /usr/local/bin/avml
```

The helper runs `avml acquire --compress`, stores `memory.lime.compressed`, and hashes each collected file in `manifest.json`. It requires room for the VM's physical RAM plus a 1 GiB margin on the VM output filesystem. The default remote folder is `/tmp`, so this writes to the guest disk; for a strictly separate evidence volume, run `sudo bash Collect-LinuxLive.sh /mounted/evidence/case-01 /usr/local/bin/avml` directly in Ubuntu. AVML may fail under kernel lockdown or unsupported memory sources. A failed acquisition remains marked failed and must not be treated as a complete image.

## Windows

Run [Collect-WindowsWireGuard.ps1](../scripts/Collect-WindowsWireGuard.ps1) in an elevated PowerShell window on the Windows system being examined:

```powershell
& '.\scripts\Collect-WindowsWireGuard.ps1'
```

It collects WireGuard service inventory, local interface addresses and routes, `wireguard /dumplog` output, accessible encrypted `.conf.dpapi` files, and native System/Application EVTX files. It hashes collected files and records errors in `manifest.json`. WireGuard's configuration ACL may prevent even an administrator from copying encrypted files; the collector records that failure. It does not decrypt DPAPI configurations.

Optional full physical RAM capture requires a verified [WinPmem mini](https://github.com/Velocidex/WinPmem) executable. Run as Administrator with sufficient free storage:

```powershell
& '.\scripts\Collect-WindowsWireGuard.ps1' -CaptureMemory -WinPmemPath 'D:\tools\winpmem_mini_x64.exe' -OutputDirectory 'D:\evidence\windows-live-01'
```

WinPmem writes `physical-memory.raw`; the script hashes the tool and resulting image. No driver or memory tool is bundled with this repository. Raw RAM and EVTX may contain credentials or unrelated personal data. Keep full bundles private and share only redacted results.

Analyze a Windows collector bundle or selected files from an offline Windows filesystem with:

```powershell
cd .\wgforensic
python -m wgforensic analyze-windows --root '..\vm-data\windows-live-<timestamp>' --output '..\results\windows-live-01'
```

Add `--pcap path\to\outer.pcap` to correlate outer packet observations. The report identifies the **observed outer source/destination IP** per relevant PCAP finding and the **local host/tunnel interface IPs** separately. A local LAN address is not automatically the public address after NAT. The Windows parser currently reports service/configuration presence and selected diagnostic lines; it inventories EVTX and RAM without decoding their binary contents. Full Windows post-mortem disk acquisition and memory-key recovery remain unvalidated.

## Collection order and claim limits

For a matched case, start the external outer-network capture, record an independent action timestamp, collect live state and RAM while the tunnel is active, stop the capture, then shut down and acquire the disk offline. Save each source's original timestamp, SHA-256, tool version, acquisition state, and failure messages. Do not mix `wg` local interface addresses with the source IP that a remote collector saw. A `mac1` public-key match is a candidate association, not proof of authenticated traffic.
