# Rosenpass preparation attempt: 3 November 2026

Status: **preflight failed; no network experiment started**. This is not a completed S7 run.

The user ran `Get-RosenpassPilot.ps1` against `ubuntu@192.168.1.22`. Official release/tag metadata was fetched in the guest and processing reached archive selection. The console reported these v0.2.3 release assets:

```text
rosenpass-aarch64-darwin-0.2.3.tar
rosenpass-oci-image-aarch64-darwin-0.2.3.tar.gz
rosenpass-oci-image-x86_64-linux-0.2.3.tar.gz
rosenpass-x86_64-linux-0.2.3.tar
```

The initial architecture-based filter matched both the native Linux archive and the OCI image, and rejected the ambiguity. The selector is now restricted to the verified native filename `rosenpass-x86_64-linux-0.2.3.tar`. Regression fixtures use the exact reported list and reject fallback to the OCI image when the native archive is absent.

No archive hash, installed binary or successful exchange is established by this failed attempt. The user was asked to rerun with a fresh timestamped directory. The evidence source for this note is the pasted console output; it is not a preserved download or independently hashed terminal transcript.
