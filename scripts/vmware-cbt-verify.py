#!/usr/bin/env python3
"""
vmware-cbt-verify - Changed Block Tracking (CBT) verifier for VMware vSphere

WHAT IT DOES
------------
Connects to a vCenter Server (or standalone ESXi host) via the vSphere API
(pyVmomi) and reports, for each virtual machine in scope, whether Changed
Block Tracking (ctkEnabled) is turned on. CBT is a prerequisite for
efficient incremental backups (VADP-based backup products call
QueryChangedDiskAreas, which requires CBT to be enabled on the VM and on
each disk being backed up). A VM can have CBT enabled at the VM config
level while an individual virtual disk still has it disabled (e.g. a disk
added after CBT was turned on, or a disk that lives on a datastore/host
that does not support CBT) -- this script checks both the VM-level flag
and each hard disk's per-device CBT state, and flags mismatches.

WHAT IT ASSUMES
----------------
- pyVmomi is installed (`pip install pyvmomi`).
- Network access to the vCenter/ESXi API endpoint (TCP 443 by default).
- Credentials with at least read-only privileges on the target VMs
  (System.View / VirtualMachine.Inventory.* is sufficient; no write
  privileges are required since this script never modifies CBT settings).
- CBT state is read from the *live* VM configuration (VirtualMachineConfigInfo
  .changeTrackingEnabled) and from each VirtualDisk's `.changeId` /
  backing `.changeTrackingEnabled`-equivalent (see NOTE in _disk_cbt_state).
  A VM that is powered off can still report accurate CBT config state;
  this is a config-level flag, not a runtime-only property.
- CBT enablement alone does not guarantee a *usable* CBT baseline -- a
  snapshot/quiesce cycle is normally needed after first enabling CBT
  before the first incremental backup can rely on it. This script reports
  the enabled/disabled state only; it does not validate backup history.
- "Templates" and VMs explicitly excluded via --exclude are skipped by
  default, since CBT is not meaningful for templates.
- TLS certificate validation is ON by default. Use --insecure only against
  endpoints with self-signed certs you have already vetted out-of-band
  (e.g. a lab vCenter); this is a deliberate, explicit opt-in.

HOW TO RUN
----------
Credentials and host are taken from flags or environment variables --
nothing is hardcoded:

    export VCENTER_HOST=vcenter.example.internal
    export VCENTER_USER='DOMAIN\\svc-backup-audit'
    export VCENTER_PASSWORD='***'

    # Human-readable report for all VMs:
    ./vmware-cbt-verify.py

    # Only VMs in a given folder/resource pool name filter, JSON output:
    ./vmware-cbt-verify.py --name-filter "prod-" --json

    # Explicit flags instead of env vars, ignoring TLS verification (lab only):
    ./vmware-cbt-verify.py --host vcenter.lab.local --user administrator@vsphere.local \\
        --password-stdin --insecure

    # Exit status: 0 = all in-scope VMs have CBT fully enabled,
    #              1 = one or more VMs have CBT disabled or partially enabled,
    #              2 = script/connection/auth error (could not complete the check)

Equivalent read-only govc command for spot-checking a single VM (for
reference/cross-check only; this script does not shell out to govc):
    govc vm.info -json <vm-name> | jq '.virtualMachines[].config.changeTrackingEnabled'
"""

import argparse
import getpass
import json
import os
import ssl
import sys
from datetime import datetime, timezone

try:
    from pyVim.connect import SmartConnect, Disconnect
    from pyVmomi import vim
except ImportError:
    print(
        "ERROR: pyVmomi is not installed. Install it with:\n"
        "    pip install pyvmomi\n",
        file=sys.stderr,
    )
    sys.exit(2)


DEFAULT_PORT = 443


def parse_args(argv=None):
    p = argparse.ArgumentParser(
        prog="vmware-cbt-verify",
        description=(
            "Verify VMware Changed Block Tracking (CBT) is enabled on VMs, "
            "at both the VM-config level and per-disk level."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Credentials resolve in this order: --password-stdin > --password flag "
            "(discouraged, visible in process list) > VCENTER_PASSWORD env var > "
            "interactive prompt.\n\n"
            "Exit codes: 0 = all in-scope VMs OK, 1 = one or more VMs have CBT "
            "disabled/partial, 2 = could not complete the check (connection/auth/etc)."
        ),
    )
    p.add_argument(
        "--host",
        default=os.environ.get("VCENTER_HOST"),
        help="vCenter/ESXi hostname or IP. Env: VCENTER_HOST. (required)",
    )
    p.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("VCENTER_PORT", DEFAULT_PORT)),
        help=f"API port. Env: VCENTER_PORT. Default: {DEFAULT_PORT}.",
    )
    p.add_argument(
        "--user",
        default=os.environ.get("VCENTER_USER"),
        help="Username for authentication. Env: VCENTER_USER. (required)",
    )
    p.add_argument(
        "--password",
        default=None,
        help=(
            "Password (discouraged: visible in shell history/process list). "
            "Prefer --password-stdin or VCENTER_PASSWORD env var."
        ),
    )
    p.add_argument(
        "--password-stdin",
        action="store_true",
        help="Read password from stdin (first line), e.g. via a secrets manager pipe.",
    )
    p.add_argument(
        "--insecure",
        action="store_true",
        help=(
            "Skip TLS certificate verification. Only for endpoints with "
            "self-signed certs you have already vetted (e.g. lab). Off by default."
        ),
    )
    p.add_argument(
        "--name-filter",
        default=None,
        help="Case-insensitive substring filter on VM name; only matching VMs are checked.",
    )
    p.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="VM name (exact match) to exclude from the check. May be repeated.",
    )
    p.add_argument(
        "--include-powered-off",
        action="store_true",
        default=True,
        help=(
            "Include powered-off VMs (default: on, since CBT config state is "
            "readable regardless of power state)."
        ),
    )
    p.add_argument(
        "--only-problems",
        action="store_true",
        help="In the human-readable report, list only VMs with CBT disabled/partial.",
    )
    p.add_argument(
        "--json",
        action="store_true",
        help="Emit a machine-readable JSON report instead of the human-readable table.",
    )
    p.add_argument(
        "--timeout",
        type=int,
        default=60,
        help="API connection timeout in seconds. Default: 60.",
    )
    args = p.parse_args(argv)

    if not args.host:
        p.error("--host is required (or set VCENTER_HOST)")
    if not args.user:
        p.error("--user is required (or set VCENTER_USER)")

    return args


def resolve_password(args):
    if args.password_stdin:
        pw = sys.stdin.readline().rstrip("\n")
        if not pw:
            print("ERROR: --password-stdin given but stdin was empty.", file=sys.stderr)
            sys.exit(2)
        return pw
    if args.password:
        return args.password
    if os.environ.get("VCENTER_PASSWORD"):
        return os.environ["VCENTER_PASSWORD"]
    # Fall back to an interactive prompt rather than failing outright -- useful
    # for ad-hoc runs, but non-interactive callers (cron, CI) should always
    # supply --password-stdin or the env var so this branch is never hit.
    if sys.stdin.isatty():
        return getpass.getpass(f"Password for {args.user}: ")
    print(
        "ERROR: no password supplied (use --password-stdin, --password, or "
        "VCENTER_PASSWORD) and stdin is not a TTY for an interactive prompt.",
        file=sys.stderr,
    )
    sys.exit(2)


def connect(args, password):
    ssl_context = None
    if args.insecure:
        ssl_context = ssl._create_unverified_context()
    else:
        ssl_context = ssl.create_default_context()

    try:
        si = SmartConnect(
            host=args.host,
            port=args.port,
            user=args.user,
            pwd=password,
            sslContext=ssl_context,
            connectionPoolTimeout=args.timeout,
        )
        return si
    except vim.fault.InvalidLogin:
        print(f"ERROR: authentication failed for user '{args.user}' on {args.host}.", file=sys.stderr)
        sys.exit(2)
    except ssl.SSLCertVerificationError as e:
        print(
            f"ERROR: TLS certificate verification failed for {args.host}: {e}\n"
            "If this is a known/trusted self-signed endpoint, re-run with --insecure.",
            file=sys.stderr,
        )
        sys.exit(2)
    except OSError as e:
        print(f"ERROR: could not connect to {args.host}:{args.port}: {e}", file=sys.stderr)
        sys.exit(2)


def _iter_vms(content):
    """Yield all VirtualMachine managed objects in the inventory (non-templates)."""
    view_mgr = content.viewManager
    container = view_mgr.CreateContainerView(
        content.rootFolder, [vim.VirtualMachine], True
    )
    try:
        for vm in container.view:
            yield vm
    finally:
        container.Destroy()


def _disk_cbt_state(vm):
    """
    Return a list of per-hard-disk CBT status dicts for a VM.

    NOTE: pyVmomi/vSphere API does not expose a distinct "per-disk CBT
    enabled" boolean separate from the VM-wide changeTrackingEnabled flag --
    CBT is enabled/disabled for the whole VM's config. What *does* vary per
    disk is whether a disk currently has a valid changeId (i.e. whether CBT
    has actually started tracking that disk, which requires a snapshot
    create/consolidate cycle after CBT was turned on, or the disk being
    present since before CBT was enabled and CBT having captured a baseline).
    A disk with CBT enabled at the VM level but no changeId yet is not
    backup-ready even though "CBT is enabled" -- so we surface changeId
    presence as the practical per-disk signal, rather than inventing a
    per-disk boolean the API doesn't provide.
    """
    disks = []
    try:
        devices = vm.config.hardware.device
    except AttributeError:
        return disks

    for dev in devices:
        if isinstance(dev, vim.vm.device.VirtualDisk):
            change_id = getattr(dev, "changeId", None)
            disks.append(
                {
                    "label": dev.deviceInfo.label if dev.deviceInfo else "unknown disk",
                    "has_change_id": bool(change_id),
                    "change_id": change_id or None,
                }
            )
    return disks


def evaluate_vm(vm):
    """Build a status record for one VM. Defensive against partially-populated config."""
    try:
        name = vm.name
    except Exception:
        name = "<unreadable-name>"

    record = {
        "name": name,
        "power_state": None,
        "is_template": None,
        "cbt_enabled": None,
        "disks": [],
        "status": "unknown",
        "notes": [],
    }

    cfg = getattr(vm, "config", None)
    if cfg is None:
        # Config can be transiently unavailable (e.g. VM mid-migration, or a
        # permissions gap on this specific object) -- report rather than crash.
        record["status"] = "error"
        record["notes"].append("VM config object was not retrievable (permissions or transient state).")
        return record

    record["is_template"] = bool(getattr(cfg, "template", False))
    record["power_state"] = str(getattr(getattr(vm, "runtime", None), "powerState", "unknown"))

    cbt_enabled = getattr(cfg, "changeTrackingEnabled", None)
    record["cbt_enabled"] = cbt_enabled

    disks = _disk_cbt_state(vm)
    record["disks"] = disks

    if cbt_enabled is None:
        record["status"] = "error"
        record["notes"].append("changeTrackingEnabled was not reported by the API.")
    elif cbt_enabled is False:
        record["status"] = "disabled"
    else:
        # VM-level CBT is on. Flag disks with no changeId yet as "pending" --
        # they won't yield a useful incremental until a snapshot cycle runs.
        pending = [d["label"] for d in disks if not d["has_change_id"]]
        if not disks:
            record["status"] = "enabled"
            record["notes"].append("VM has no hard disks to evaluate.")
        elif pending:
            record["status"] = "partial"
            record["notes"].append(
                "CBT enabled at VM level but no changeId yet on: " + ", ".join(pending)
                + " (run a snapshot create/remove cycle to establish a CBT baseline)."
            )
        else:
            record["status"] = "enabled"

    return record


def build_report(si, args):
    content = si.RetrieveContent()
    results = []

    for vm in _iter_vms(content):
        try:
            if getattr(vm, "config", None) and vm.config.template:
                continue  # templates don't participate in incremental backup CBT
        except Exception:
            pass

        try:
            vm_name = vm.name
        except Exception:
            vm_name = None

        if vm_name in args.exclude:
            continue
        if args.name_filter and (not vm_name or args.name_filter.lower() not in vm_name.lower()):
            continue

        results.append(evaluate_vm(vm))

    return results


def render_human(results, only_problems):
    lines = []
    problems = [r for r in results if r["status"] in ("disabled", "partial", "error")]
    scope = problems if only_problems else results

    lines.append(f"CBT verification report - {datetime.now(timezone.utc).isoformat()}")
    lines.append(f"VMs in scope: {len(results)}  |  OK: {len(results) - len(problems)}  |  Problems: {len(problems)}")
    lines.append("-" * 72)

    if not scope:
        lines.append("(no matching VMs to display)" if only_problems and not problems else "(no VMs in scope)")

    for r in scope:
        marker = {"enabled": "OK", "disabled": "FAIL", "partial": "WARN", "error": "ERROR", "unknown": "?"}.get(r["status"], "?")
        lines.append(f"[{marker:5}] {r['name']}  (power={r['power_state']}, cbt_enabled={r['cbt_enabled']})")
        for note in r["notes"]:
            lines.append(f"          note: {note}")

    return "\n".join(lines)


def main(argv=None):
    args = parse_args(argv)
    password = resolve_password(args)

    si = connect(args, password)
    try:
        results = build_report(si, args)
    finally:
        try:
            Disconnect(si)
        except Exception:
            pass  # best-effort cleanup; nothing actionable if disconnect itself fails

    has_problems = any(r["status"] in ("disabled", "partial", "error") for r in results)

    if args.json:
        payload = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "host": args.host,
            "vm_count": len(results),
            "problem_count": sum(1 for r in results if r["status"] in ("disabled", "partial", "error")),
            "vms": results,
        }
        print(json.dumps(payload, indent=2))
    else:
        print(render_human(results, args.only_problems))

    sys.exit(1 if has_problems else 0)


if __name__ == "__main__":
    main()
