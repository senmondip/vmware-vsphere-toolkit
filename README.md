# vmware-vsphere-toolkit

Read-only PowerCLI scripts for auditing VMware vSphere environments against data-protection requirements.

Each script queries vCenter or an ESXi host, evaluates one aspect of backup readiness or platform health, and writes a CSV report. Input is a vCenter connection and, where relevant, a list of VMs already known to be protected by the backup platform. Nothing is modified.

## Scripts

| Script | Purpose |
| --- | --- |
| `vmware-vm-backup-coverage` | Cross-references vCenter inventory against protected VMs to list machines with no backup coverage. |
| `vmware-snapshot-audit` | Finds snapshots older than N days and estimates reclaimable space. |
| `vmware-cbt-verify` | Verifies Changed Block Tracking is enabled on VMs whose incremental backups depend on it. |
| `vmware-host-health` | Collects ESXi host state, datastore capacity and HA/DRS posture. |

## Requirements

- PowerShell 7.0 or later
- VMware PowerCLI 13.0 or later (`Install-Module VMware.PowerCLI`)
- A vCenter Server or ESXi host account with read-only privileges
- `vmware-vm-backup-coverage` additionally needs a CSV export of protected VM names from the backup platform

## Usage

Connect to vCenter, then run a script:

```powershell
Connect-VIServer vcenter.example.com

./vmware-vm-backup-coverage.ps1 -ProtectedVMList ./protected-vms.csv -OutputPath ./reports
./vmware-snapshot-audit.ps1 -OlderThanDays 14 -OutputPath ./reports
./vmware-cbt-verify.ps1 -OutputPath ./reports
./vmware-host-health.ps1 -Cluster "Production" -OutputPath ./reports
```

Each script writes a timestamped CSV to `-OutputPath` and prints a summary to the console. Run `Get-Help ./<script>.ps1 -Full` for the complete parameter list.

Scripts are generalised from production data-protection work and contain no customer data or site specifics.
