# Review of the 11:49 host preflight

The original [preflight record](preflight-20261109-114954.json) passed its 13 **host-side** checks: v2 snapshot present, client powered off, peer reachable, synchronized Windows Time status, tools available, and 53.89 GiB free. Preserve its `ready_for_first_formal_run: true` field as the output of that script version.

After the check, the operator reported that the client had performed an unattended upgrade during the preceding shutdown. The host preflight did not test in-guest automatic-update policy. Therefore its `ready` field **does not authorize a formal run**: an automatic upgrade can alter package history and contend with the deliberate S0 installation after a baseline restore. [Ubuntu's automatic-update documentation](https://ubuntu.com/server/docs/how-to/software/automatic-updates/) describes startup catch-up behavior and the `APT::Periodic` controls.

The preflight script now requires a verified v3 APT-freeze baseline as an additional check. The original 13/13 host result remains valid within its scope. Formal readiness requires the new snapshot and record, followed by a fresh preflight and the v3 logging check. No formal register row has been changed.
