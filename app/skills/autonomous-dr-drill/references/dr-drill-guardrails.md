# Isolated Sandbox DR Fire-Drill Guardrails

1. **Network Isolation:** Ephemeral drill VMs MUST launch inside a dedicated sandbox/drill subnet with `--no-address` (no external IP) and zero routing to production SAP ABAP/Java application servers or production HSR peers.
2. **Zero Production Mutation:** Source GCE snapshots are read-only; cloning a temporary disk from a snapshot has zero performance or availability impact on the active Primary HANA VM.
3. **Deterministic Verification:** Recovery is considered verified only after `SYSTEMDB` and the target Tenant DB reach `ACTIVE_STATUS = 'YES'` in `M_DATABASE` and answer SQL health checks.
4. **Automatic TTL Teardown:** Ephemeral drill VMs and temporary disks are tagged with a strict TTL (30–240 minutes) and destroyed automatically after certificate archival.
