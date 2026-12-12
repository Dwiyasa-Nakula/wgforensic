# Controlled Linux study: hands-on walkthrough

**Status: 30 of 30 valid formal runs collected.** The [run register](../results/run-register.csv) has four preserved invalid attempts and no planned attempts, including replacement S4b-04. The [matrix audit](../results/lifecycle-study/formal-matrix-audit-20261110-102409.json) reports zero referenced-file integrity mismatches and 22/30 runs qualified for subsecond timing. The [S0 mirror amendment](formal-linux-amendment-20261110-apt-mirror.md) and [S4b capture amendment](formal-linux-amendment-20261110-s4b-capture.md) explain the invalid attempts and tool changes. The October/November namespace pilots remain outside the formal matrix. The `WGCleanENV` client uses the [frozen v3 baseline](../results/formal-preflight/baseline-v3-verification.md); its imported-image provenance and separate `/boot` check remain qualified in the [baseline status](../results/lifecycle-rehearsal/baseline-status.md).

This guide uses:

| Role                                   | Suggested system                                                 | Purpose                                                                                                                                                                                                                                               |
| -------------------------------------- | ---------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Client under examination**     | Ubuntu 24.04 VM `WGCleanENV` | The only machine whose WireGuard artifacts are scored. Its imported-image provenance and filesystem health must be documented before treating the snapshot as a validated clean baseline. Start without WireGuard installed. |
| **Peer and application witness** | Your existing Ubuntu VM, once its health and network are checked | Runs the other WireGuard endpoint and records HTTP/DNS arrivals separately from the client. Do not use its old filesystem as the clean client baseline. If its unresolved filesystem issues affect logging, use a fresh peer VM for the formal study. |
| **Packet collector**             | Windows host, using VirtualBox NIC tracing on the client VM      | Saves the client's outer packets without installing a capture program inside the client.                                                                                                                                                              |

Use an isolated VirtualBox **host-only** network as the WireGuard underlay. The examples use `192.168.56.10/24` for the client and `192.168.56.20/24` for the peer; choose another unused subnet if this one conflicts. Keep a separate NAT or bridged adapter for updates/SSH. On the new client, the host-only adapter is assumed to be **VirtualBox NIC 2**. Inspect the actual NIC number and Linux interface name before copying commands. Oracle documents [host-only networking](https://docs.oracle.com/en/virtualization/virtualbox/7.1/user/networkingdetails.html), [NIC tracing](https://docs.oracle.com/en/virtualization/virtualbox/7.1/user/vboxmanage.html), and [snapshot behavior](https://docs.oracle.com/en/virtualization/virtualbox/7.1/user/vboxmanage.html).

**Important disk rule:** [Acquire-UbuntuDisk.ps1](../scripts/Acquire-UbuntuDisk.ps1) copies the old VM's specified VDI as a flat file. After a VirtualBox snapshot, new writes go to **differencing disks**. Copying only the base VDI will not capture a run's current disk state. Validate snapshot-aware export on one rehearsal checkpoint before starting the 30 formal runs. Oracle explains the [differencing-image relationship](https://docs.oracle.com/en/virtualization/virtualbox/7.1/user/storage.html).

## 1. Prepare and document a clean client baseline

### 1.1 Create the client VM and isolated link

1. The intended clean-room route is to create a **new Ubuntu 24.04 VM from a fresh installer ISO**. The actual `WGCleanENV` client appears to use an imported Ubuntu VDI. Record its source and SHA-256, and verify absence of prior WireGuard traces before accepting it as the formal baseline. Do not clone the October development VM for the clean client: it already has WireGuard installation and filesystem history.
2. Give the client one NAT/bridged adapter for management and a second **host-only** adapter for the experiment. Add a host-only adapter to the existing peer VM too. Record each adapter's VirtualBox number and `ip -br addr` name. Keep the subnet and adapter ordering fixed.

Clean VM IP:

```
lo               UNKNOWN        127.0.0.1/8 ::1/128 
enp0s3           UP             10.0.2.15/24 fd17:625c:f037:2:4346:21b:a44f:227d/64 fd17:625c:f037:2:a00:27ff:fe73:b2f2/64 fe80::a00:27ff:fe73:b2f2/64 
enp0s8           UP             192.168.56.102/24 fe80::19b1:c1ce:e3d9:5201/64

nmcli device status
DEVICE  TYPE      STATE                   CONNECTION       
enp0s3  ethernet  connected               netplan-enp0s3   
enp0s8  ethernet  connected               Wired connection 1 
lo      loopback  connected (externally)  lo

sudo nmcli connection add type ethernet ifname enp0s8 con-name wg-lab-underlay ipv4.method manual ipv4.addresses 192.168.56.10/24 ipv6.method disabled
Connection 'wg-lab-underlay' (f4d74c01-e31a-419a-9627-b89f0f457c88) successfully added.
ubuntu@ubuntu2204:~$ sudo nmcli connection up wg-lab-underlay
Connection successfully activated (D-Bus active path: /org/freedesktop/NetworkManager/ActiveConnection/4)
```

Old VM IP:

```
ip -br addr
lo               UNKNOWN        127.0.0.1/8 ::1/128 
enp0s3           UP             <DHCP-address>/24 fe80::.../64
enp0s8           UP             10.0.3.15/24 fd17:625c:f037:3:5eb7:9ce3:6624:d5e/64 fd17:625c:f037:3:79fe:f96c:219e:ee0f/64 fe80::9ae5:febb:1f13:3fda/64 
enp0s9           UP             192.168.56.103/24 fe80::3b78:f646:3495:ef8b/64
```

1. On the client, install only the baseline tools needed for administration and workload checks:

   ```bash
   sudo apt-get update
   sudo apt-get install -y openssh-server curl dnsutils
   ip -br addr
   nmcli device status
   ```
2. If NetworkManager manages the new client host-only adapter, give it a persistent address. Replace `enp0s8` with the actual **client** host-only interface:

   ```bash
   sudo nmcli connection add type ethernet ifname enp0s8 con-name wg-lab-underlay ipv4.method manual ipv4.addresses 192.168.56.10/24 ipv6.method disabled
   sudo nmcli connection up wg-lab-underlay
   ```

   On the peer, use its own host-only interface name and `192.168.56.20/24`. If `nmcli` is unavailable, configure the same static addresses with that guest's network manager and record its configuration. Check `ping -c 2 192.168.56.20` from the client and the reverse direction from the peer. The syntax follows the [NetworkManager static-address examples](https://networkmanager.dev/docs/api/latest/nmcli-examples.html).

   The existing peer previously showed `enp0s9` at DHCP address `192.168.56.103/24`. If it is still managed by NetworkManager, set the planned static address once on that peer:

   ```bash
   sudo nmcli connection add type ethernet ifname enp0s9 con-name wg-lab-peer ipv4.method manual ipv4.addresses 192.168.56.20/24 ipv6.method disabled
   sudo nmcli connection up wg-lab-peer
   ip -br addr show enp0s9
   ping -c 2 192.168.56.10
   ```

   Verify the interface name and do not add a duplicate profile if `wg-lab-peer` already exists. Record the peer address and reachability before S1/S2.
3. Check that the **client** has not yet acquired WireGuard evidence. Save the command outputs outside the VM as `baseline-notes.md`:

   ```bash
   cat /etc/os-release
   uname -a
   ip -br addr
   findmnt -no SOURCE,FSTYPE /
   lsblk -f
   timedatectl status
   dpkg-query -W wireguard-tools
   ip link show wg0
   ls -la /etc/wireguard
   ```

   The last three commands may say “not found” or return nonzero; record those results as expected baseline observations. Also record `VBoxManage --version`, VM UUID, CPU/RAM/disk settings, logging mode, host-only subnet, client/peer IPs, and the SHA-256 of any fixed workload file. Do not place private keys in the notes.

```
cat /etc/os-release
uname -a
ip -br addr
findmnt -no SOURCE,FSTYPE /
lsblk -f
timedatectl status
dpkg-query -W wireguard-tools
ip link show wg0
ls -la /etc/wireguard
PRETTY_NAME="Ubuntu 24.04 LTS"
NAME="Ubuntu"
VERSION_ID="24.04"
VERSION="24.04 LTS (Noble Numbat)"
VERSION_CODENAME=noble
ID=ubuntu
ID_LIKE=debian
HOME_URL="https://www.ubuntu.com/"
SUPPORT_URL="https://help.ubuntu.com/"
BUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"
PRIVACY_POLICY_URL="https://www.ubuntu.com/legal/terms-and-policies/privacy-policy"
UBUNTU_CODENAME=noble
LOGO=ubuntu-logo
Linux ubuntu2204 6.8.0-31-generic #31-Ubuntu SMP PREEMPT_DYNAMIC Sat Apr 20 00:40:06 UTC 2024 x86_64 x86_64 x86_64 GNU/Linux
lo               UNKNOWN        127.0.0.1/8 ::1/128 
enp0s3           UP             10.0.2.15/24 fd17:625c:f037:2:4346:21b:a44f:227d/64 fd17:625c:f037:2:a00:27ff:fe73:b2f2/64 fe80::a00:27ff:fe73:b2f2/64 
enp0s8           UP             192.168.56.10/24 
/dev/mapper/ubuntu--vg-ubuntu--lv ext4
NAME FSTYPE FSVER LABEL           UUID                                   FSAVAIL FSUSE% MOUNTPOINTS
loop0
                                                                               0   100% /snap/bare/5
loop1
                                                                               0   100% /snap/core22/1380
loop2
                                                                               0   100% /snap/firefox/4173
loop3
                                                                               0   100% /snap/firmware-updater/127
loop4
                                                                               0   100% /snap/gnome-42-2204/176
loop5
                                                                               0   100% /snap/gtk-common-themes/1535
loop6
                                                                               0   100% /snap/snap-store/1124
loop7
                                                                               0   100% /snap/snapd/21465
loop8
                                                                               0   100% /snap/snapd-desktop-integration/157
sda                                                                                   
├─sda1
│                                                                                     
├─sda2
│    ext4   1.0                   39c81670-58eb-4bcb-a864-186ed67cb6c7      1.7G     5% /boot
└─sda3
     LVM2_m LVM2                  c8nMcl-K7bV-g31m-F6St-1Q32-5a3Q-CMOAGp              
  └─ubuntu--vg-ubuntu--lv
     ext4   1.0                   83da8a40-4b40-47ba-a284-068b32b91bac    104.2G     8% /var/snap/firefox/common/host-hunspell
                                                                                        /
sr0  iso966 Jolie VBox_GAs_7.2.22 2026-10-19-19-06-42-17                       0   100% /media/ubuntu/VBox_GAs_7.2.22
               Local time: Sun 2026-11-08 09:52:45 EST
           Universal time: Sun 2026-11-08 14:52:45 UTC
                 RTC time: Sun 2026-11-08 14:52:45
                Time zone: America/New_York (EST, -0500)
System clock synchronized: yes
              NTP service: inactive
          RTC in local TZ: no
dpkg-query: no packages found matching wireguard-tools
Device "wg0" does not exist.
ls: cannot access '/etc/wireguard': No such file or directory
```

### 1.2 Check the root filesystem **offline**

Shut down the new client normally. Boot that client from the Ubuntu live ISO using **Try Ubuntu**, so its installed root filesystem is not mounted. For the already-created `WGCleanENV` snapshot, first restore `baseline-pre-wireguard-v1` while powered off, then perform this read-only check on the restored state. In the live environment:

```bash
lsblk -f
sudo vgchange -ay
findmnt
sudo e2fsck -f -n /dev/mapper/<actual-root-LV>
echo $?
```

Replace the final path with the ext4 root device shown by `lsblk -f`; a non-LVM installation will have a different path. Confirm that device does **not** appear as mounted in `findmnt`. Record the full `e2fsck` output and exit code in the baseline notes, using a screenshot or a destination outside the client disk. Accept the baseline only if this read-only check reports no errors. If it reports inconsistencies, investigate or reinstall the **new client VM** before taking a baseline snapshot. Do not repair the preserved October evidence image. Ubuntu's [e2fsck manual](https://manpages.ubuntu.com/manpages/noble/man8/e2fsck.8.html) says mounted-filesystem results are invalid, even for a read-only check.

For the actual `WGCleanENV` baseline, the operator instead booted the installed kernel with a temporary GRUB `break=mount` argument. At that initramfs breakpoint, `/proc/mounts` showed no installed-root mount; `e2fsck -f -n` completed all five passes on `/dev/mapper/ubuntu--vg-ubuntu--lv` with exit code `0`. The operator then exited the breakpoint and reached the normal graphical login screen. This is a valid unmounted-root check for this snapshot. Preserve the console record, and check the separate ext4 `/boot` partition at the next offline checkpoint.

Power off the live environment, remove the ISO, boot the installed client once, verify its host-only address and `timedatectl status`, then shut it down normally again.

```
sudo tune2fs -l $(findmnt -no SOURCE /) | grep -E "Filesystem state|errors"
sudo dmesg | grep -i ext4
Filesystem state:         clean
[    5.808214] EXT4-fs (dm-0): mounted filesystem 83da8a40-4b40-47ba-a284-068b32b91bac ro with ordered data mode. Quota mode: none.
[    7.427375] EXT4-fs (dm-0): re-mounted 83da8a40-4b40-47ba-a284-068b32b91bac r/w. Quota mode: none.
[   10.608812] EXT4-fs (sda2): mounted filesystem 39c81670-58eb-4bcb-a864-186ed67cb6c7 r/w with ordered data mode. Quota mode: none.
```

### 1.3 Take a **powered-off** baseline snapshot

In your Windows PowerShell terminal, under the same Windows account that runs VirtualBox:

```powershell
$VBox = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
$ClientVm = 'WGCleanENV'
$Baseline = 'baseline-pre-wireguard-v1'
& $VBox list vms
& $VBox showvminfo $ClientVm --machinereadable
& $VBox snapshot $ClientVm take $Baseline --description='Clean Ubuntu 24.04; no WireGuard installed; offline ext4 check passed'
& $VBox snapshot $ClientVm list --details
```

The user has already taken this snapshot as UUID `188b79d2-3e7b-47c5-a382-2af1aa72e41f`; do not create it again merely to follow this example. Run `snapshot take` only after VirtualBox shows **Powered Off**. Record its UUID, the VM UUID, snapshot time, filesystem-check result, and tool versions in `baseline-notes.md`. A powered-off snapshot avoids saving a running guest state. Oracle documents [snapshot creation, restoration and differencing disks](https://docs.oracle.com/en/virtualization/virtualbox/7.1/user/vboxmanage.html). Do not restore until you have copied or preserved everything from the current run: restoring a snapshot discards the VM's unsaved current state.

```
"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" snapshot "WGCleanENV" take "baseline-pre-wireguard-v1" 
0%...10%...20%...30%...40%...50%...60%...70%...80%...90%...100%
Snapshot taken. UUID: 188b79d2-3e7b-47c5-a382-2af1aa72e41f
```

## 2. Measure the host–guest clock relationship

Check Windows synchronization with `w32tm /query /status` and guest synchronization with `timedatectl status`. These show synchronization status, **not a measured offset between the two systems**. Ubuntu documents the meaning of [timedatectl status](https://manpages.ubuntu.com/manpages/noble/man1/timedatectl.1.html).

For a direct bracketed estimate, run this in Windows PowerShell after the client boots. Change the SSH address if needed. Noninteractive SSH authentication makes the round-trip bound much smaller; a password prompt is included in the measured delay and can make the result too imprecise for subsecond claims.

```powershell
$ClientSsh = 'ubuntu@192.168.56.10'
$before = [DateTimeOffset]::UtcNow
$guestMsText = & ssh $ClientSsh 'date -u +%s%3N'
$after = [DateTimeOffset]::UtcNow
if ($LASTEXITCODE -ne 0 -or $guestMsText -notmatch '^\d{13}$') { throw 'Guest clock sample failed' }
$midpoint = $before.AddTicks([long](($after - $before).Ticks / 2))
$guestTime = [DateTimeOffset]::FromUnixTimeMilliseconds([long]$guestMsText)
[pscustomobject]@{
    host_before_utc = $before.ToString('o')
    guest_utc = $guestTime.ToString('o')
    host_after_utc = $after.ToString('o')
    guest_minus_host_ms = [math]::Round(($guestTime - $midpoint).TotalMilliseconds, 3)
    round_trip_ms = [math]::Round(($after - $before).TotalMilliseconds, 3)
    half_round_trip_bound_ms = [math]::Round(($after - $before).TotalMilliseconds / 2, 3)
} | Format-List
```

Repeat the sample five times and keep the one with the shortest round trip, plus the complete set. The half-round-trip value bounds the midpoint estimate under the assumption that the guest timestamp occurred between the two host timestamps; allow additional clock-read and millisecond-rounding error. This is **not proof that the clocks agree exactly**. Repeat before and after each run, record peer/collector clock status too, and freeze a timeline tolerance compatible with the observed uncertainty. If SSH takes seconds or clock synchronization is off, use wider time windows and label finer correlations inconclusive.

The [clock helper](../scripts/Measure-LinuxStudyClock.ps1) runs these five samples and writes JSON from your Windows PowerShell session:

```powershell
& '.\scripts\Measure-LinuxStudyClock.ps1' -VmHost 192.168.56.10
```

The first `WGCleanENV` result included SSH password entry in each sample, giving a 3.04-second best round trip, and Windows `w32tm` reported its service stopped. To reduce authentication delay without changing the VM baseline, use [the one-session clock sampler](../scripts/measure_linux_study_clock_session.py):

```powershell
python .\scripts\measure_linux_study_clock_session.py --host 192.168.56.10
```

It prompts for SSH authentication once and measures ten request/response exchanges over that connection. Preserve both records; synchronize the Windows host and repeat the offset measurement before and after each formal run. In S2-02, the client's best-sample guest-minus-host offset moved from -1630.596 ms to -596.432 ms during the rehearsal, while the peer moved from -652.966 to -666.991 ms. All four records say the Windows Time service was stopped. Check host time synchronization and both guests' time services, then repeat the same one-session samples before formal runs. Do not claim subsecond alignment across devices from the S2-02 timestamps.

## 3. Rehearse N0, N1, S0, S1 and S2

These are **rehearsals** and must remain outside [run-register.csv](../results/run-register.csv). Restore the powered-off client baseline before each separate case. The peer may keep its own stable WireGuard installation, but give it a fresh run log and update its expected client public key for S0–S2.

For **N0 only**, the [N0 runner](../scripts/Invoke-LinuxN0Rehearsal.ps1) performs the baseline restore, GUI boot, 60-second observation, host NIC trace, before/after clock samples, client live collection, sanitized export, clean shutdown, and post-run snapshot. Shut down `WGCleanENV` normally first, then run it in the Windows PowerShell account that owns VirtualBox:

```powershell
& '.\scripts\Invoke-LinuxN0Rehearsal.ps1'
```

It creates `results/lifecycle-rehearsal/rehearsal-N0-01` and separate `vm-data` bundles. It stops on an error and retains any partial evidence for review. The manual steps below remain the reference procedure and cover S0–S2.

After N0 is verified and the VM is powered off, the [N1 runner](../scripts/Invoke-LinuxN1Rehearsal.ps1) repeats that collection sequence with one known non-WireGuard UDP datagram to the Windows host-only address `192.168.56.1:51820`:

```powershell
& '.\scripts\Invoke-LinuxN1Rehearsal.ps1'
```

Keep `stimulus.json` separate from client evidence during blind scoring. [The rehearsal verifier](../scripts/verify_linux_rehearsal.py) checks the copied file hashes, snapshot presence, and N0/N1 packet expectations.

For each rehearsal, first create a Windows result folder, boot the client, then start a **host-side trace of client NIC 2** before the action:

```powershell
$VBox = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
$ClientVm = 'WGCleanENV'
$Run = 'rehearsal-N0-01'  # change for every case
$RunDir = Join-Path (Resolve-Path '.').Path "results\lifecycle-rehearsal\$Run"
if (Test-Path -LiteralPath $RunDir) { throw "Run folder already exists: $RunDir" }
New-Item -ItemType Directory -Path $RunDir | Out-Null
& $VBox controlvm $ClientVm nictracefile2 (Join-Path $RunDir 'outer.pcap')
& $VBox controlvm $ClientVm nictrace2 on
```

When the scenario and any live collection finish, stop the trace and hash it:

```powershell
& $VBox controlvm $ClientVm nictrace2 off
Get-FileHash (Join-Path $RunDir 'outer.pcap') -Algorithm SHA256
tshark -r (Join-Path $RunDir 'outer.pcap') -Y 'udp.port == 51820'
```

`nictrace2` means the **second VirtualBox adapter**, not the Linux name `enp0s8`. Check the PCAP actually contains the expected outer traffic before relying on this method. VirtualBox documents the [NIC trace commands](https://docs.oracle.com/en/virtualization/virtualbox/7.1/user/vboxmanage.html).

The [rehearsal capture helper](../scripts/Invoke-LinuxRehearsalCapture.ps1) automates the start/stop trace commands, checks that NIC 2 is host-only, and writes a capture manifest plus run-note template. Run it from **your Windows PowerShell terminal**, after restoring the baseline and booting the client. Change the scenario and run ID together:

```powershell
& '.\scripts\Invoke-LinuxRehearsalCapture.ps1' -Phase Start -Scenario N0 -RunId rehearsal-N0-01
# Perform and record the scenario actions while tracing.
& '.\scripts\Invoke-LinuxRehearsalCapture.ps1' -Phase Stop -Scenario N0 -RunId rehearsal-N0-01
```

| Rehearsal    | Client action after restoring baseline                                                                                                                             | Expected independent observation                                                                                       |
| ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------- |
| **N0** | No WireGuard installation or tunnel action; observe for the fixed duration.                                                                                        | No valid WG exchange in the host PCAP and no client WG configuration/runtime state. Other ordinary traffic may appear. |
| **N1** | Send a deliberately non-WireGuard UDP payload to peer port 51820 (example below); do not install WG.                                                               | One known unrelated UDP stimulus in the host PCAP; parser must not call it a WG handshake.                             |
| **S0** | Install `wireguard-tools`, generate a client key and save `wg0.conf`, but do **not** run `wg-quick up` or enable its service.                          | Configuration and package evidence; no client `wg0` interface or handshake.                                          |
| **S1** | Repeat S0 setup from the restored baseline, prepare the peer, then `sudo wg-quick up wg0`. Let `PersistentKeepalive` trigger a handshake; do not run HTTP/DNS. | Outer initiation/response and client/peer latest-handshake state; no application arrival logs.                         |
| **S2** | Repeat S1, then fetch a known 1,024-byte file and query `pilot.test` over the tunnel.                                                                            | Host outer PCAP, matching file SHA-256, and independent peer HTTP/DNS records.                                         |

For N1, from the client (replace the peer's **underlay** address if different):

```bash
python3 - <<'PY'
import socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
    probe.sendto(b'not-a-wireguard-packet', ('192.168.56.20', 51820))
PY
```

For S0–S2, create a new client private key **after** restoring the baseline, never in the baseline snapshot:

```bash
sudo apt-get install -y wireguard-tools
sudo install -d -m 700 /etc/wireguard
sudo sh -c 'set -eu; umask 077; test ! -e /etc/wireguard/client.key; test ! -e /etc/wireguard/client.pub; wg genkey > /etc/wireguard/client.key; wg pubkey < /etc/wireguard/client.key > /etc/wireguard/client.pub'
sudo cat /etc/wireguard/client.pub
```

Record only the public key in the evaluator notes. On the peer, install `wireguard-tools` if necessary and generate its **fixed peer key once** (save the public value; do not display or export the private one):

```bash
sudo apt-get install -y wireguard-tools
sudo install -d -m 700 /etc/wireguard
sudo sh -c 'set -eu; umask 077; test ! -e /etc/wireguard/peer.key; test ! -e /etc/wireguard/peer.pub; wg genkey > /etc/wireguard/peer.key; wg pubkey < /etc/wireguard/peer.key > /etc/wireguard/peer.pub'
sudo cat /etc/wireguard/peer.pub
```

Do this only once on the peer; on later runs reuse its stored key. For each S0–S2 run, create `/etc/wireguard/wg0.conf` on the **client** with mode `0600`. Set `PEER_PUBLIC` to the peer's public key, then build the file inside the client without printing its private key:

```bash
PEER_PUBLIC='<paste the peer public key>'
sudo env PEER_PUBLIC="$PEER_PUBLIC" bash -c '
set -eu
umask 077
test ! -e /etc/wireguard/wg0.conf
private=$(cat /etc/wireguard/client.key)
printf "[Interface]\nAddress = 10.239.0.1/32\nPrivateKey = %s\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.239.0.2/32\nEndpoint = 192.168.56.20:51820\nPersistentKeepalive = 25\n" "$private" "$PEER_PUBLIC" > /etc/wireguard/wg0.conf
'
```

The client file has these fields:

```ini
[Interface]
Address = 10.239.0.1/32
PrivateKey = <client.key contents>

[Peer]
PublicKey = <peer public key>
AllowedIPs = 10.239.0.2/32
Endpoint = 192.168.56.20:51820
PersistentKeepalive = 25
```

On the peer, set `CLIENT_PUBLIC` to the **current run's** client public key. If its old `wg0` is active, first run `sudo wg-quick down wg0`; then create its configuration and bring it back up:

```bash
CLIENT_PUBLIC='<paste the client public key>'
sudo env CLIENT_PUBLIC="$CLIENT_PUBLIC" bash -c '
umask 077
private=$(cat /etc/wireguard/peer.key)
printf "[Interface]\nAddress = 10.239.0.2/32\nListenPort = 51820\nPrivateKey = %s\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.239.0.1/32\n" "$private" "$CLIENT_PUBLIC" > /etc/wireguard/wg0.conf
'
sudo wg-quick up wg0
```

The peer's `wg0` can be up for S0, but the **client** must stay down. Do not paste either private key into the project, chat, PCAP notes or shareable reports. For S1/S2, run `sudo wg-quick up wg0` on the client and record:

```bash
sudo wg show wg0 public-key
sudo wg show wg0 endpoints
sudo wg show wg0 latest-handshakes
sudo wg show wg0 transfer
```

The existing [namespace pilot script](../scripts/run-ubuntu-netlab.py) has standalone HTTP and DNS worker modes that can serve as **peer-side rehearsal stimuli** after the peer tunnel is up. From Windows PowerShell, copy that script to the peer and record its SHA-256:

```powershell
Get-FileHash '.\scripts\run-ubuntu-netlab.py' -Algorithm SHA256
scp '.\scripts\run-ubuntu-netlab.py' 'ubuntu@192.168.56.20:/tmp/run-ubuntu-netlab.py'
```

In two peer terminals, use a unique `peer_dir` for S2:

```bash
peer_dir=/tmp/wg-peer-rehearsal-S2-01
mkdir -p "$peer_dir"
python3 - "$peer_dir/workload.bin" <<'PY'
from pathlib import Path
import sys
Path(sys.argv[1]).write_bytes(bytes(range(256)) * 4)
PY
sha256sum "$peer_dir/workload.bin"
python3 /tmp/run-ubuntu-netlab.py _http "$peer_dir" "$peer_dir/http.ready" 2>&1 | tee "$peer_dir/http.log"
```

In the second peer terminal:

```bash
peer_dir=/tmp/wg-peer-rehearsal-S2-01
python3 /tmp/run-ubuntu-netlab.py _dns "$peer_dir/dns.ready" "$peer_dir/dns-events.jsonl" "$peer_dir/stop"
```

The helper binds its services to tunnel IP `10.239.0.2`, HTTP port `18080`, and DNS port `15353`; keep these values fixed. From the **client**, after both `*.ready` files exist:

```bash
curl --noproxy '*' --fail --show-error --output /tmp/wg-workload.bin http://10.239.0.2:18080/workload.bin
sha256sum /tmp/wg-workload.bin
dig @10.239.0.2 -p 15353 pilot.test A +short +noedns
```

The peer's `http.log`, `dns-events.jsonl`, and workload hash are **evaluator-only ground truth**. Copy them to a separate host folder; do not supply them to `wgforensic` as client evidence. The HTTP worker is stopped with Ctrl+C; the DNS worker stops when the peer creates its `stop` file. The client-download hash must equal the peer's known payload hash.

Collect client live state at the specified checkpoint with [Get-UbuntuLive.ps1](../scripts/Get-UbuntuLive.ps1), using the client's reachable SSH address:

```powershell
& '.\scripts\Get-UbuntuLive.ps1' -VmHost 192.168.56.10
```

The collector writes to guest `/tmp`, so record its timing and effects. For a quick **rehearsal-only** sanitized file export, [Get-UbuntuPilot.ps1](../scripts/Get-UbuntuPilot.ps1) without `-NetworkLab` can copy selected client artifacts:

```powershell
& '.\scripts\Get-UbuntuPilot.ps1' -VmHost 192.168.56.10
```

This export is not a post-mortem disk image. Keep each returned timestamped path in the run notes.

Before restoring the baseline, stop the trace, save peer logs and host action times, measure the clock offset again, and preserve the desired checkpoint. Then run `sudo poweroff` **inside the client**, wait until VirtualBox shows **Powered Off**, take a uniquely named **post** snapshot, record its UUID, and restore the baseline:

```powershell
& $VBox snapshot $ClientVm take 'rehearsal-N0-01-post'
& $VBox snapshot $ClientVm list --details
& $VBox snapshot $ClientVm restore $Baseline
```

Use the matching run name in each command. Restoring discards the client's current unsaved changes; Oracle documents this [restore behavior](https://docs.oracle.com/en/virtualization/virtualbox/7.1/user/vboxmanage.html). Do not restore until the PCAP, logs, live bundle, notes and checkpoint metadata are saved.

## 4. Validate one snapshot-aware disk extraction

Pick one rehearsal **post** snapshot. While the client is powered off, use VirtualBox's full **Clone** of that named snapshot to create a temporary analysis VM/disk. Oracle's [`clonevm --snapshot` documentation](https://docs.oracle.com/en/virtualization/virtualbox/7.2/user/vboxmanage.html) describes cloning a named snapshot; use a **full** clone, not a linked clone, for this working copy. Record its `.vbox` and VDI path, size, SHA-256, source snapshot UUID, and VirtualBox version. Analyze the clone's VDI with the existing [VDI/LVM tools](../scripts/inspect_vdi.py) and compare known S2 files and logs with the peer records.

The completed S2 rehearsal has post snapshot `rehearsal-S2-02-post` (UUID `fe82592e-ab4a-4ca5-ada1-bf78c2347150`). From the Windows PowerShell project folder, with `WGCleanENV` powered off, run:

```powershell
& '.\scripts\Prepare-LinuxS2DiskClone.ps1'
```

This script checks the saved S2 verification and snapshot UUID, requires at least 30 GiB free on the target drive, and makes a full, unregistered clone in `vm-data/analysis-clones/WGCleanENV-S2-02-analysis`. It hashes the independent VDI, runs a read-only VDI geometry probe, and writes [the clone manifest](../results/lifecycle-rehearsal/rehearsal-S2-02/disk-clone-manifest.json). It leaves the source VM and snapshot chain untouched. The full clone was created with VirtualBox 7.2.22; its 8,070,889,472-byte VDI has SHA-256 `d9c1c6ccbfacd8c04c00f7363ed4c105543383bd168630d46c3594c781f0e21a`.

The clone's ext4 root LV was materialized as a derived sparse working view and inspected read only. The [selected-file comparison](../results/lifecycle-rehearsal/rehearsal-S2-02/disk-clone-validation.json) matched **9/9** disk files to earlier live records, including the original `/etc/wireguard/wg0.conf` hash and the three run JSON records under `/tmp`. The raw private key was handled only in memory and was not written to the comparison result. The cloned VDI hash was unchanged before and after. This establishes selected-file agreement for this S2 checkpoint; it is not a full-byte or full-filesystem validation. The derived sparse root view is still present and can be used for a read-only native filesystem check.

From WSL Ubuntu in the project folder, preserve the native ext4 result with:

```bash
python3 scripts/validate-native-linux.py --project . --filesystem --filesystem-image 'vm-data/analysis-clones/WGCleanENV-S2-02-analysis/root-lv.img'
```

The helper verifies the derived-image manifest and that the file is not associated with a loop device, then runs `dumpe2fs -h` and `e2fsck -f -n` without repairing it. The [saved S2 native check](../results/native-validation-20261109-041739/native-comparison.json) completed with `checks_agree`: all five `e2fsck` passes exited `0`, and `dumpe2fs` reported a clean root ext4 filesystem. The sparse view remains for review and is rebuildable from the hashed clone VDI.

The **original evidence** for a checkpoint is its VirtualBox snapshot plus all parent differencing/base disks needed to reconstruct it. Keep that chain and its hashes together. The full clone is a derived working copy. Do not copy just the baseline `.vdi`, call it the S2 disk, or delete a parent snapshot file manually. If the snapshot clone/extraction or integrity check fails, fix the method before collecting formal runs.

## 5. Freeze the procedure and execute the 30-run matrix

After all five rehearsals pass, write a dated protocol version that fixes: VM versions; host-only topology; logging mode; exact configuration and workload; observation window; before/after checkpoint times; collector order; clock-tolerance rule; disk-chain handling; positive/negative claim units; manual examination checklist; and tool SHA-256/version. Keep the rehearsal cases outside the formal register. The [evidence rules](evidence-rules.md) define the scoring units and ground-truth fields.

The five rehearsals now pass. For the many formal SSH collections, [Setup-LinuxStudySsh.ps1](../scripts/Setup-LinuxStudySsh.ps1) installed the invoking Windows user's public Ed25519 key on both disposable VMs and created powered-off `baseline-pre-wireguard-v2`, UUID `23e94275-bdfb-444d-9df1-4dfe07e955db`, after restoring v1. The [saved record](../results/lifecycle-rehearsal/ssh-baseline-v2.json) confirms passwordless client/peer login, absence of WireGuard on the client, and normal shutdown. The private key stays in the Windows profile; the original v1 and S2 post snapshots remain in the VM tree. [Check-LinuxStudyClockStability.ps1](../scripts/Check-LinuxStudyClockStability.ps1) restored v2, sampled client/peer offsets, and shut the client down normally. The [first v2 sample](../results/lifecycle-rehearsal/clock-stability-20261109-105507/readiness-review.json) had stable relative offsets but an unsynchronized host and was a false pass. After Windows Time resync, the [corrected sample](../results/lifecycle-rehearsal/clock-stability-20261109-110300/clock-stability-summary.json) passed its short-window rule: 8.597 ms client and 1.210 ms peer offset shifts. Repeat host and guest clock checks around each formal run.

Before assigning a formal run ID, run the read-only [formal preflight](../scripts/Test-LinuxFormalPreflight.ps1) from the Windows account that owns VirtualBox, while the client is powered off and the peer is running:

```powershell
& '.\scripts\Test-LinuxFormalPreflight.ps1'
```

The [9 November host preflight](../results/formal-preflight/preflight-20261109-114954.json) passed 13/13 host checks with 53.89 GiB free. Its [readiness review](../results/formal-preflight/preflight-20261109-114954-readiness-review.md) explains why the original `ready: true` does **not** clear the newly observed guest-update condition. A pass does not verify guest logging or guarantee enough room for all 30 snapshots. The operator saw an unattended upgrade during the preceding client shutdown. [Ubuntu documents](https://ubuntu.com/server/docs/how-to/software/automatic-updates/) that its automatic-update timers can run after a VM boots and can block package operations; that would confound repeated package-history and timing measurements. Preserve v2, then derive a new controlled baseline that disables automatic APT actions on this disposable client:

```powershell
& '.\scripts\Prepare-LinuxFormalBaselineV3.ps1'
```

The helper completed on 9 November 2026: it restored v2, stopped/disabled the two APT timers, set both documented `APT::Periodic` values to `0`, waited for any already-started APT service, checked `dpkg --audit` and absence of WireGuard, performed a normal shutdown and fresh boot, verified the frozen state again, and took powered-off `baseline-pre-wireguard-v3-frozen-apt`, UUID `d136ee20-41b8-4c48-98f7-f6700fb2500a`. The [verification review](../results/formal-preflight/baseline-v3-verification.md) and [fresh 14/14 preflight](../results/formal-preflight/preflight-20261109-120409.json) passed. V2 remains preserved. Use **v3** for each formal restore. Deliberate `wireguard-tools` installation remains part of S0 and later positive runs.

The [v3 prepare and verify records](../results/formal-preflight/baseline-v3-verification.md) already captured `systemd-analyze cat-config` across separate boots: there is no active `Storage=` assignment, `ForwardToSyslog=yes` is the listed drop-in, and persistent journal files existed. The [S2 clone review](../results/lifecycle-rehearsal/rehearsal-S2-02/logging-review.md) independently found persistent journals. The separate [logging recorder](../scripts/Record-LinuxFormalBaseline.ps1) is available if the team wants `journalctl --list-boots` and current root mount/discard output before a formal run:

```powershell
& '.\scripts\Record-LinuxFormalBaseline.ps1'
```

It restores v3, boots the client, saves `systemd-analyze cat-config systemd/journald.conf`, the `/var/log/journal` directory and files, `journalctl --list-boots`, and root discard-capability output, then requests a normal shutdown. The next scenario runner must restore v3 again. The [`cat-config` command](https://www.freedesktop.org/software/systemd/man/261/systemd-analyze.html) displays the main file and drop-ins in precedence order. This extra boot is optional because the v3 records already contain the logging configuration and journal-file count needed to describe the baseline.

The dated [formal protocol](formal-linux-protocol-v1.md) fixes the conditions and timing. The [lifecycle tool amendment](formal-linux-amendment-20261110-lifecycle-tools.md) records the S3-S5b implementation. All 30 valid formal rows are collected. S2-01/S2-02 are preserved as invalid, with S2-04/S2-05 as replacements; S0-02 is preserved invalid due to a package-mirror mismatch, with S0-04 as its replacement; S4b-01 is preserved invalid due to a lost main PCAP, with S4b-04 as its replacement. The completed S0-02 preservation command was:

```powershell
& '.\scripts\Preserve-LinuxS0MirrorFailure.ps1'
```

Confirm that the register has no planned rows without touching either VM:

```powershell
& '.\scripts\Invoke-LinuxFormalBatch.ps1' -DryRun
```

The collection command was:

```powershell
& '.\scripts\Invoke-LinuxFormalBatch.ps1'
```

The batch took a fresh host preflight and followed register order, restoring v3 for each row, capturing NIC 2 and clocks, collecting live and sanitized file evidence, taking a powered-off post snapshot, checking the full VDI parent chain, and marking a row `collected` only after verification. The S3-S5b rows also collected paired before/after live and file views; S4b kept two PCAP segments. Four failed attempts were retained as invalid and replaced with new IDs. The [matrix audit](../results/lifecycle-study/formal-matrix-audit-20261110-102409.json) cross-checks the collected rows and referenced files before claim-level scoring.

The v3 baseline's parent VDI hashes are recorded in [v3-disk-chain.json](../results/formal-preflight/v3-disk-chain.json). A post-run snapshot is a VDI chain, so its `disk-chain.json` lists all required disks rather than a single image hash. Ground truth stays in `ground-truth-manifest.json` for later blind scoring. `run-manifest.json` records whether the clock observations qualify a subsecond timeline; a collection can be complete while fine timing remains inconclusive.

Do **not** create 30 full 20 GB VDI copies by default. Snapshot differencing files can be smaller, but their actual growth and any live-state files must be measured during rehearsal; preserve every parent needed for reconstruction. If the projected space exceeds your available disk, obtain separate evidence storage or narrow the study **before** freezing the protocol. The current October VDI and VM core remain separate historical pilot evidence.

Keep passwords and private keys in the lab machines and terminal; share only the recorded path or error from a formal run.
