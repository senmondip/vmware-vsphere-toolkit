#!/usr/bin/env python3
"""
vmware-host-health - ESXi host health snapshot for VMware vSphere.

What it does:
    Collects a read-only operational health snapshot from a VMware vCenter
    Server (or standalone ESXi host) covering:
      1. ESXi host state (connection, power, maintenance mode, alarm posture,
         CPU and memory utilization).
      2. Datastore capacity (accessibility, maintenance state, used/free
         capacity, and thin-provisioning overcommitment).
      3. Cluster HA/DRS posture (vSphere HA enabled, host monitoring,
         admission control, effective vs. total hosts, DRS mode).

    Produces either a human-readable report with actionable findings or a
    structured JSON report (--json), and exits with a monitoring-friendly
    status code:
      0 = OK (all checks healthy)
      1 = WARNING (non-critical degradation or threshold breach)
      2 = CRITICAL (host down/disconnected, inaccessible datastore, red alarm,
          or critical capacity breach)
      3 = ERROR (missing tooling, missing credentials, invalid arguments, or
          API query failure)

Operational assumptions:
    - Uses Broadcom/VMware's `govc` CLI (github.com/vmware/govmomi/govc) rather
      than SSH/esxcli because HA/DRS cluster posture lives only in vCenter's
      VIM API, and `govc` speaks the vSphere Web Services API over HTTPS.
    - Requires `govc` in PATH (or specified via --govc-bin) and read-only
      vSphere permissions across Datacenters, Clusters, Hosts, and Datastores.
    - Targets a vCenter Server (`VirtualCenter`) for full output. Against a
      standalone ESXi host (`HostAgent`), clusters are unavailable and HA/DRS
      posture is reported as not applicable rather than failing.
    - TLS certificate verification is enabled by default. Self-signed vCenter
      certificates require --ca-certs / GOVC_TLS_CA_CERTS or --insecure /
      GOVC_INSECURE=1.
    - vSphere DRS requires Enterprise Plus (or equivalent) licensing; DRS
      disabled is treated as informational unless --require-drs is set, whereas
      vSphere HA disabled on a multi-host cluster is flagged as a warning.

How to run:
    export GOVC_URL="https://vcenter.example.invalid/sdk"
    export GOVC_USERNAME="readonly@vsphere.local"
    export GOVC_PASSWORD="your-secret-password"
    export GOVC_TLS_CA_CERTS="/etc/ssl/certs/vcenter-ca.pem"

    # Human-readable report
    ./vmware-host-health

    # Scoped to one datacenter and cluster, JSON output for automation
    ./vmware-host-health --datacenter DC1 --cluster Prod-Cluster --json

    # Explicit flags with password read from a file (never passed on argv)
    ./vmware-host-health --url https://vcenter.example.invalid/sdk \
        --username readonly@vsphere.local --password-file /run/secrets/vc_pw
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any
from urllib.parse import urlparse, urlunparse

EXIT_OK = 0
EXIT_WARN = 1
EXIT_CRIT = 2
EXIT_ERROR = 3

SEVERITY_RANK = {"OK": 0, "INFO": 0, "WARN": 1, "CRITICAL": 2}


class HealthCheckError(RuntimeError):
    """Raised when tooling, credentials, or vSphere API calls fail."""


@dataclass
class Finding:
    severity: str  # INFO | WARN | CRITICAL
    component: str  # cluster | host | datastore
    target: str
    message: str
    action: str


@dataclass
class HostSnapshot:
    name: str
    path: str
    overall_status: str
    connection_state: str
    power_state: str
    in_maintenance_mode: bool | None
    cpu_usage_pct: float | None
    mem_usage_pct: float | None
    cpu_used_mhz: int | None
    cpu_total_mhz: int | None
    mem_used_mib: int | None
    mem_total_mib: int | None
    product_version: str
    product_build: str
    health: str = "OK"


@dataclass
class DatastoreSnapshot:
    name: str
    path: str
    ds_type: str
    overall_status: str
    accessible: bool | None
    maintenance_mode: str
    multiple_host_access: bool | None
    capacity_bytes: int | None
    free_bytes: int | None
    uncommitted_bytes: int | None
    used_pct: float | None
    free_pct: float | None
    overcommit_pct: float | None
    health: str = "OK"


@dataclass
class ClusterSnapshot:
    name: str
    path: str
    overall_status: str
    num_hosts: int | None
    num_effective_hosts: int | None
    ha_enabled: bool | None
    ha_host_monitoring: str
    ha_vm_monitoring: str
    ha_admission_control: bool | None
    drs_enabled: bool | None
    drs_default_behavior: str
    drs_vmotion_rate: int | None
    health: str = "OK"


@dataclass
class TargetMetadata:
    name: str
    full_name: str
    version: str
    build: str
    api_type: str


@dataclass
class HealthReport:
    generated_at: str
    target_url: str
    scope: str
    overall_status: str
    target: TargetMetadata
    clusters: list[ClusterSnapshot] = field(default_factory=list)
    hosts: list[HostSnapshot] = field(default_factory=list)
    datastores: list[DatastoreSnapshot] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)


def _first_env(*names: str) -> str | None:
    for name in names:
        val = os.environ.get(name)
        if val is not None and val.strip() != "":
            return val.strip()
    return None


def _parse_bool_env(val: str | None) -> bool:
    if val is None:
        return False
    return val.strip().lower() in {"1", "true", "yes", "on"}


def _redact_url_credentials(raw_url: str) -> str:
    """Strip userinfo from a URL before printing it in logs, errors, or JSON."""
    try:
        parsed = urlparse(raw_url)
        if not parsed.netloc or "@" not in parsed.netloc:
            return raw_url
        host_part = parsed.netloc.split("@", 1)[1]
        return urlunparse(parsed._replace(netloc=f"<redacted>@{host_part}"))
    except ValueError:
        return "<invalid-url>"


def _get_ci(mapping: Any, *keys: str, default: Any = None) -> Any:
    """
    Case-insensitive, underscore-insensitive dict lookup.

    govc serializes vim25 Go structs using PascalCase (e.g. 'DasConfig'), while
    some endpoints or versions use camelCase or snake_case. Normalizing keys
    avoids brittle coupling to a single serialization casing.
    """
    if not isinstance(mapping, dict):
        return default
    normalized = {str(k).lower().replace("_", ""): v for k, v in mapping.items()}
    for key in keys:
        hit = normalized.get(key.lower().replace("_", ""))
        if hit is not None:
            return hit
    return default


def _as_int(val: Any) -> int | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def _as_bool(val: Any) -> bool | None:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        low = val.strip().lower()
        if low in {"true", "1", "yes"}:
            return True
        if low in {"false", "0", "no"}:
            return False
    return None


def _as_str(val: Any, default: str = "unknown") -> str:
    if val is None:
        return default
    text = str(val).strip()
    return text if text else default


def _worst_severity(*severities: str) -> str:
    best = "OK"
    for sev in severities:
        if SEVERITY_RANK.get(sev, 0) > SEVERITY_RANK.get(best, 0):
            best = sev
    return best


def _format_bytes(num_bytes: int | None) -> str:
    if num_bytes is None:
        return "n/a"
    units = ("B", "KiB", "MiB", "GiB", "TiB", "PiB")
    value = float(num_bytes)
    for unit in units:
        if abs(value) < 1024.0 or unit == units[-1]:
            return f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{num_bytes} B"


def _validate_pct(value: str) -> float:
    try:
        num = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"must be a number, got {value!r}") from exc
    if not 0.0 <= num <= 100.0:
        raise argparse.ArgumentTypeError(f"must be between 0 and 100, got {num}")
    return num


def _validate_positive_int(value: str) -> int:
    try:
        num = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"must be an integer, got {value!r}") from exc
    if num <= 0:
        raise argparse.ArgumentTypeError(f"must be > 0, got {num}")
    return num


class GovcClient:
    """Thin, defensive wrapper around the `govc` CLI."""

    def __init__(
        self,
        govc_bin: str,
        env: dict[str, str],
        timeout: int,
    ) -> None:
        self.govc_bin = govc_bin
        self.env = env
        self.timeout = timeout

    def run_json(self, args: list[str]) -> Any:
        cmd = [self.govc_bin, *args]
        try:
            proc = subprocess.run(
                cmd,
                env=self.env,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise HealthCheckError(
                f"Timed out after {self.timeout}s running: govc {' '.join(args)}"
            ) from exc
        except OSError as exc:
            raise HealthCheckError(
                f"Failed to execute {self.govc_bin!r}: {exc}"
            ) from exc

        if proc.returncode != 0:
            err_detail = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
            raise HealthCheckError(
                f"govc {' '.join(args)} failed: {err_detail}"
            )

        raw = proc.stdout.strip()
        if not raw or raw == "null":
            return None

        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            # Some govc commands emit newline-delimited JSON objects when
            # multiple entities are returned; decode line-by-line defensively.
            items: list[Any] = []
            for line in raw.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    items.append(json.loads(line))
                except json.JSONDecodeError as exc:
                    raise HealthCheckError(
                        f"Malformed JSON from `govc {' '.join(args)}`: {exc}"
                    ) from exc
            return items

    def about(self) -> TargetMetadata:
        data = self.run_json(["about", "-json"])
        if not isinstance(data, dict):
            raise HealthCheckError("Unexpected response from `govc about -json`.")
        about = _get_ci(data, "About", default=data)
        return TargetMetadata(
            name=_as_str(_get_ci(about, "Name")),
            full_name=_as_str(_get_ci(about, "FullName")),
            version=_as_str(_get_ci(about, "Version")),
            build=_as_str(_get_ci(about, "Build")),
            api_type=_as_str(_get_ci(about, "ApiType")),
        )

    def find_paths(self, root_path: str, obj_type: str) -> list[str]:
        # `govc find -json <root> -type <h|s|c>` returns a JSON array of
        # inventory paths, or `null` when nothing matches.
        data = self.run_json(["find", "-json", root_path, "-type", obj_type])
        if data is None:
            return []
        if not isinstance(data, list):
            raise HealthCheckError(
                f"Unexpected `govc find -type {obj_type}` output type: {type(data).__name__}"
            )
        return [str(item) for item in data if isinstance(item, str) and item.strip()]

    def collect_props(self, path: str, properties: list[str]) -> dict[str, Any]:
        """
        Collect named VIM properties for a single managed object path.

        `govc object.collect -json <path> <prop1> <prop2> ...` returns a list of
        `{"Name": "<prop>", "Val": <value>}` DynamicProperty entries.
        """
        data = self.run_json(["object.collect", "-json", path, *properties])
        props: dict[str, Any] = {}
        if data is None:
            return props

        entries: list[Any] = []
        if isinstance(data, list):
            entries = data
        elif isinstance(data, dict):
            # Support ObjectContent / PropSet wrappers if emitted by newer/older govc.
            prop_set = _get_ci(data, "PropSet")
            if isinstance(prop_set, list):
                entries = prop_set
            else:
                objs = _get_ci(data, "Objects")
                if isinstance(objs, list) and objs:
                    first_ps = _get_ci(objs[0], "PropSet")
                    if isinstance(first_ps, list):
                        entries = first_ps

        for item in entries:
            if not isinstance(item, dict):
                continue
            name = _get_ci(item, "Name")
            if isinstance(name, str) and name:
                props[name] = _get_ci(item, "Val")
        return props


def build_govc_env(args: argparse.Namespace) -> tuple[dict[str, str], str]:
    """
    Validate and assemble the subprocess environment for `govc`.

    Credentials are passed strictly via subprocess environment variables (never
    CLI arguments) so passwords are not exposed in process listings (`ps`).
    """
    url = args.url or _first_env("GOVC_URL", "VSPHERE_URL")
    if not url:
        raise HealthCheckError(
            "Missing vSphere URL. Set --url or GOVC_URL (e.g. https://vcenter.example.invalid/sdk)."
        )

    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise HealthCheckError(
            f"Invalid vSphere URL {_redact_url_credentials(url)!r}. Expected http(s)://host/sdk."
        )

    has_url_creds = parsed.username is not None and parsed.password is not None
    username = args.username or _first_env("GOVC_USERNAME", "VSPHERE_USERNAME")

    password: str | None = None
    if args.password_file:
        pw_path = Path(args.password_file)
        try:
            password = pw_path.read_text(encoding="utf-8").rstrip("\r\n")
        except OSError as exc:
            raise HealthCheckError(
                f"Unable to read password file {str(pw_path)!r}: {exc}"
            ) from exc
        if not password:
            raise HealthCheckError(f"Password file {str(pw_path)!r} is empty.")
    else:
        password = _first_env("GOVC_PASSWORD", "VSPHERE_PASSWORD")

    if not has_url_creds:
        if not username:
            raise HealthCheckError(
                "Missing vSphere username. Set --username or GOVC_USERNAME."
            )
        if not password:
            raise HealthCheckError(
                "Missing vSphere password. Set GOVC_PASSWORD or use --password-file."
            )

    env = os.environ.copy()
    env["GOVC_URL"] = url
    if username:
        env["GOVC_USERNAME"] = username
    if password:
        env["GOVC_PASSWORD"] = password

    ca_certs = args.ca_certs or _first_env("GOVC_TLS_CA_CERTS")
    if ca_certs:
        if not Path(ca_certs).is_file():
            raise HealthCheckError(f"CA bundle file does not exist: {ca_certs!r}")
        env["GOVC_TLS_CA_CERTS"] = ca_certs

    insecure = args.insecure or _parse_bool_env(_first_env("GOVC_INSECURE"))
    if insecure:
        env["GOVC_INSECURE"] = "1"
    else:
        # Ensure an inherited GOVC_INSECURE doesn't bypass TLS silently unless explicit.
        env.pop("GOVC_INSECURE", None)

    return env, _redact_url_credentials(url)


def collect_hosts(
    client: GovcClient,
    scope_root: str,
    cluster_filter: str | None,
    args: argparse.Namespace,
) -> tuple[list[HostSnapshot], list[Finding]]:
    host_props = [
        "name",
        "summary.overallStatus",
        "summary.runtime.connectionState",
        "summary.runtime.powerState",
        "summary.runtime.inMaintenanceMode",
        "summary.hardware.memorySize",
        "summary.hardware.cpuMhz",
        "summary.hardware.numCpuCores",
        "summary.quickStats.overallCpuUsage",
        "summary.quickStats.overallMemoryUsage",
        "summary.config.product.version",
        "summary.config.product.build",
    ]
    paths = client.find_paths(scope_root, "h")
    if cluster_filter:
        needle = f"/{cluster_filter.strip('/')}/"
        paths = [p for p in paths if needle in p or p.endswith(f"/{cluster_filter.strip('/')}")]

    snapshots: list[HostSnapshot] = []
    findings: list[Finding] = []

    for path in sorted(paths):
        props = client.collect_props(path, host_props)
        name = _as_str(props.get("name"), default=path.rsplit("/", 1)[-1])
        overall = _as_str(props.get("summary.overallStatus")).lower()
        conn = _as_str(props.get("summary.runtime.connectionState"))
        power = _as_str(props.get("summary.runtime.powerState"))
        maint = _as_bool(props.get("summary.runtime.inMaintenanceMode"))

        # vSphere API unit asymmetry: hardware.memorySize is bytes, while
        # quickStats.overallMemoryUsage is reported in MiB.
        mem_total_bytes = _as_int(props.get("summary.hardware.memorySize"))
        mem_total_mib = mem_total_bytes // (1024 * 1024) if mem_total_bytes is not None else None
        mem_used_mib = _as_int(props.get("summary.quickStats.overallMemoryUsage"))

        cpu_mhz_per_core = _as_int(props.get("summary.hardware.cpuMhz"))
        cpu_cores = _as_int(props.get("summary.hardware.numCpuCores"))
        cpu_total_mhz = (
            cpu_mhz_per_core * cpu_cores
            if cpu_mhz_per_core is not None and cpu_cores is not None
            else None
        )
        cpu_used_mhz = _as_int(props.get("summary.quickStats.overallCpuUsage"))

        cpu_pct: float | None = None
        if cpu_used_mhz is not None and cpu_total_mhz and cpu_total_mhz > 0:
            cpu_pct = round((cpu_used_mhz / cpu_total_mhz) * 100.0, 1)

        mem_pct: float | None = None
        if mem_used_mib is not None and mem_total_mib and mem_total_mib > 0:
            mem_pct = round((mem_used_mib / mem_total_mib) * 100.0, 1)

        host_findings: list[Finding] = []

        if conn.lower() != "connected":
            host_findings.append(
                Finding(
                    severity="CRITICAL",
                    component="host",
                    target=name,
                    message=f"Host connection state is {conn!r}.",
                    action="Verify management network (vmk0), hostd/vpxa services, and out-of-band BMC/iDRAC/iLO.",
                )
            )
        if power.lower() != "poweredon":
            host_findings.append(
                Finding(
                    severity="CRITICAL",
                    component="host",
                    target=name,
                    message=f"Host power state is {power!r}.",
                    action="Check physical power and BMC logs before reconnecting host to cluster.",
                )
            )
        if maint is True:
            host_findings.append(
                Finding(
                    severity="WARN",
                    component="host",
                    target=name,
                    message="Host is in maintenance mode.",
                    action="Confirm planned maintenance; exit maintenance mode when work completes to restore N+1 capacity.",
                )
            )
        if overall == "red":
            host_findings.append(
                Finding(
                    severity="CRITICAL",
                    component="host",
                    target=name,
                    message="Host overall alarm status is RED.",
                    action="Inspect active vCenter host alarms and hardware health sensors immediately.",
                )
            )
        elif overall in {"yellow", "gray"}:
            host_findings.append(
                Finding(
                    severity="WARN",
                    component="host",
                    target=name,
                    message=f"Host overall alarm status is {overall.upper()}.",
                    action="Review host triggered alarms and sensor warnings in vCenter.",
                )
            )

        if cpu_pct is not None:
            if cpu_pct >= args.cpu_crit:
                host_findings.append(
                    Finding(
                        severity="CRITICAL",
                        component="host",
                        target=name,
                        message=f"Host CPU utilization is {cpu_pct:.1f}% (>= {args.cpu_crit:.0f}%).",
                        action="Verify DRS balancing or migrate/right-size CPU-heavy VMs off this host.",
                    )
                )
            elif cpu_pct >= args.cpu_warn:
                host_findings.append(
                    Finding(
                        severity="WARN",
                        component="host",
                        target=name,
                        message=f"Host CPU utilization is {cpu_pct:.1f}% (>= {args.cpu_warn:.0f}%).",
                        action="Monitor CPU contention (ready/co-stop) and confirm DRS is balancing load.",
                    )
                )

        if mem_pct is not None:
            if mem_pct >= args.mem_crit:
                host_findings.append(
                    Finding(
                        severity="CRITICAL",
                        component="host",
                        target=name,
                        message=f"Host memory utilization is {mem_pct:.1f}% (>= {args.mem_crit:.0f}%).",
                        action="Check for ballooning/swapping and evacuate workloads to relieve host memory pressure.",
                    )
                )
            elif mem_pct >= args.mem_warn:
                host_findings.append(
                    Finding(
                        severity="WARN",
                        component="host",
                        target=name,
                        message=f"Host memory utilization is {mem_pct:.1f}% (>= {args.mem_warn:.0f}%).",
                        action="Review memory reservations and cluster failover headroom.",
                    )
                )

        host_health = _worst_severity(*(f.severity for f in host_findings))
        snapshots.append(
            HostSnapshot(
                name=name,
                path=path,
                overall_status=overall,
                connection_state=conn,
                power_state=power,
                in_maintenance_mode=maint,
                cpu_usage_pct=cpu_pct,
                mem_usage_pct=mem_pct,
                cpu_used_mhz=cpu_used_mhz,
                cpu_total_mhz=cpu_total_mhz,
                mem_used_mib=mem_used_mib,
                mem_total_mib=mem_total_mib,
                product_version=_as_str(props.get("summary.config.product.version")),
                product_build=_as_str(props.get("summary.config.product.build")),
                health=host_health,
            )
        )
        findings.extend(host_findings)

    return snapshots, findings


def collect_datastores(
    client: GovcClient,
    scope_root: str,
    args: argparse.Namespace,
) -> tuple[list[DatastoreSnapshot], list[Finding]]:
    ds_props = [
        "name",
        "overallStatus",
        "summary.type",
        "summary.capacity",
        "summary.freeSpace",
        "summary.uncommitted",
        "summary.accessible",
        "summary.maintenanceMode",
        "summary.multipleHostAccess",
    ]
    paths = client.find_paths(scope_root, "s")
    snapshots: list[DatastoreSnapshot] = []
    findings: list[Finding] = []

    for path in sorted(paths):
        props = client.collect_props(path, ds_props)
        name = _as_str(props.get("name"), default=path.rsplit("/", 1)[-1])
        overall = _as_str(props.get("overallStatus")).lower()
        ds_type = _as_str(props.get("summary.type"))
        accessible = _as_bool(props.get("summary.accessible"))
        maint = _as_str(props.get("summary.maintenanceMode"), default="normal")
        multi_host = _as_bool(props.get("summary.multipleHostAccess"))
        capacity = _as_int(props.get("summary.capacity"))
        free = _as_int(props.get("summary.freeSpace"))
        uncommitted = _as_int(props.get("summary.uncommitted"))

        used_pct: float | None = None
        free_pct: float | None = None
        overcommit_pct: float | None = None
        if capacity and capacity > 0 and free is not None:
            used = max(capacity - free, 0)
            used_pct = round((used / capacity) * 100.0, 1)
            free_pct = round((free / capacity) * 100.0, 1)
            if uncommitted is not None:
                provisioned = used + max(uncommitted, 0)
                overcommit_pct = round((provisioned / capacity) * 100.0, 1)

        ds_findings: list[Finding] = []

        if accessible is False:
            ds_findings.append(
                Finding(
                    severity="CRITICAL",
                    component="datastore",
                    target=name,
                    message="Datastore is INACCESSIBLE.",
                    action="Check SAN/NAS fabric, storage array health, and ESXi HBA/iSCSI/NFS paths.",
                )
            )
        if maint.lower() != "normal":
            ds_findings.append(
                Finding(
                    severity="WARN",
                    component="datastore",
                    target=name,
                    message=f"Datastore maintenance state is {maint!r}.",
                    action="Verify Storage DRS maintenance workflow and confirm VM disks were evacuated.",
                )
            )
        if overall == "red":
            ds_findings.append(
                Finding(
                    severity="CRITICAL",
                    component="datastore",
                    target=name,
                    message="Datastore overall alarm status is RED.",
                    action="Inspect datastore alarms (APD/PDL, latency, or capacity) in vCenter.",
                )
            )
        elif overall == "yellow":
            ds_findings.append(
                Finding(
                    severity="WARN",
                    component="datastore",
                    target=name,
                    message="Datastore overall alarm status is YELLOW.",
                    action="Review datastore warning alarms in vCenter.",
                )
            )

        if used_pct is not None:
            if used_pct >= args.ds_crit:
                ds_findings.append(
                    Finding(
                        severity="CRITICAL",
                        component="datastore",
                        target=name,
                        message=f"Datastore is {used_pct:.1f}% full ({_format_bytes(free)} free, >= {args.ds_crit:.0f}%).",
                        action="Free space immediately (remove stale snapshots, Storage vMotion VMs, or expand LUN/volume).",
                    )
                )
            elif used_pct >= args.ds_warn:
                ds_findings.append(
                    Finding(
                        severity="WARN",
                        component="datastore",
                        target=name,
                        message=f"Datastore is {used_pct:.1f}% full ({_format_bytes(free)} free, >= {args.ds_warn:.0f}%).",
                        action="Plan capacity expansion or Storage vMotion rebalancing before snapshots fill the volume.",
                    )
                )

        if overcommit_pct is not None and overcommit_pct >= args.overcommit_warn:
            ds_findings.append(
                Finding(
                    severity="WARN",
                    component="datastore",
                    target=name,
                    message=f"Thin-provisioned commitment is {overcommit_pct:.1f}% (>= {args.overcommit_warn:.0f}%).",
                    action="Audit thin-provisioned VMDKs and snapshots to prevent unexpected out-of-space pauses.",
                )
            )

        ds_health = _worst_severity(*(f.severity for f in ds_findings))
        snapshots.append(
            DatastoreSnapshot(
                name=name,
                path=path,
                ds_type=ds_type,
                overall_status=overall,
                accessible=accessible,
                maintenance_mode=maint,
                multiple_host_access=multi_host,
                capacity_bytes=capacity,
                free_bytes=free,
                uncommitted_bytes=uncommitted,
                used_pct=used_pct,
                free_pct=free_pct,
                overcommit_pct=overcommit_pct,
                health=ds_health,
            )
        )
        findings.extend(ds_findings)

    return snapshots, findings


def collect_clusters(
    client: GovcClient,
    scope_root: str,
    cluster_filter: str | None,
    args: argparse.Namespace,
) -> tuple[list[ClusterSnapshot], list[Finding]]:
    cluster_props = [
        "name",
        "overallStatus",
        "summary.numHosts",
        "summary.numEffectiveHosts",
        "configurationEx.dasConfig",
        "configurationEx.drsConfig",
    ]
    paths = client.find_paths(scope_root, "c")
    if cluster_filter:
        target_name = cluster_filter.strip("/")
        paths = [
            p for p in paths
            if p.rsplit("/", 1)[-1] == target_name or p.strip("/") == target_name
        ]

    snapshots: list[ClusterSnapshot] = []
    findings: list[Finding] = []

    for path in sorted(paths):
        props = client.collect_props(path, cluster_props)
        name = _as_str(props.get("name"), default=path.rsplit("/", 1)[-1])
        overall = _as_str(props.get("overallStatus")).lower()
        num_hosts = _as_int(props.get("summary.numHosts"))
        num_eff = _as_int(props.get("summary.numEffectiveHosts"))

        das = props.get("configurationEx.dasConfig")
        drs = props.get("configurationEx.drsConfig")

        ha_enabled = _as_bool(_get_ci(das, "Enabled"))
        ha_host_mon = _as_str(_get_ci(das, "HostMonitoring"), default="n/a")
        ha_vm_mon = _as_str(_get_ci(das, "VmMonitoring"), default="n/a")
        ha_adm_ctrl = _as_bool(_get_ci(das, "AdmissionControlEnabled"))

        drs_enabled = _as_bool(_get_ci(drs, "Enabled"))
        drs_behavior = _as_str(_get_ci(drs, "DefaultVmBehavior"), default="n/a")
        drs_rate = _as_int(_get_ci(drs, "VmotionRate"))

        cl_findings: list[Finding] = []

        if overall == "red":
            cl_findings.append(
                Finding(
                    severity="CRITICAL",
                    component="cluster",
                    target=name,
                    message="Cluster overall alarm status is RED.",
                    action="Check vCenter cluster alarms (HA failover capacity, vSAN, or EVC/network issues).",
                )
            )
        elif overall == "yellow":
            cl_findings.append(
                Finding(
                    severity="WARN",
                    component="cluster",
                    target=name,
                    message="Cluster overall alarm status is YELLOW.",
                    action="Review cluster warnings in vCenter.",
                )
            )

        if num_hosts is not None and num_eff is not None and num_eff < num_hosts:
            cl_findings.append(
                Finding(
                    severity="WARN",
                    component="cluster",
                    target=name,
                    message=f"Only {num_eff}/{num_hosts} cluster hosts are effective.",
                    action="Investigate hosts in maintenance mode, disconnected, or failing HA agent election.",
                )
            )

        # Single-host clusters cannot fail over via HA; only warn on >= 2 hosts
        # (or when --require-ha is explicitly set).
        multi_host_cluster = num_hosts is None or num_hosts >= 2
        if ha_enabled is False and (multi_host_cluster or args.require_ha):
            cl_findings.append(
                Finding(
                    severity="WARN",
                    component="cluster",
                    target=name,
                    message="vSphere HA is DISABLED on cluster.",
                    action="Enable vSphere HA in Cluster Configure -> Services -> vSphere Availability.",
                )
            )
        elif ha_enabled is True:
            if ha_host_mon.lower() == "disabled":
                cl_findings.append(
                    Finding(
                        severity="WARN",
                        component="cluster",
                        target=name,
                        message="vSphere HA Host Monitoring is disabled.",
                        action="Re-enable HA Host Monitoring once host network maintenance is complete.",
                    )
                )
            if ha_adm_ctrl is False:
                cl_findings.append(
                    Finding(
                        severity="WARN",
                        component="cluster",
                        target=name,
                        message="vSphere HA Admission Control is disabled.",
                        action="Enable Admission Control to guarantee failover capacity during host loss.",
                    )
                )

        if drs_enabled is False and args.require_drs:
            cl_findings.append(
                Finding(
                    severity="WARN",
                    component="cluster",
                    target=name,
                    message="vSphere DRS is DISABLED on cluster (--require-drs).",
                    action="Enable vSphere DRS (or remove --require-drs if cluster lacks Enterprise Plus licensing).",
                )
            )
        elif drs_enabled is True and drs_behavior.lower() == "manual":
            cl_findings.append(
                Finding(
                    severity="INFO",
                    component="cluster",
                    target=name,
                    message="vSphere DRS is in 'manual' mode; migrations require manual approval.",
                    action="Consider 'fullyAutomated' if automatic host load balancing is desired.",
                )
            )

        cl_health = _worst_severity(*(f.severity for f in cl_findings))
        snapshots.append(
            ClusterSnapshot(
                name=name,
                path=path,
                overall_status=overall,
                num_hosts=num_hosts,
                num_effective_hosts=num_eff,
                ha_enabled=ha_enabled,
                ha_host_monitoring=ha_host_mon,
                ha_vm_monitoring=ha_vm_mon,
                ha_admission_control=ha_adm_ctrl,
                drs_enabled=drs_enabled,
                drs_default_behavior=drs_behavior,
                drs_vmotion_rate=drs_rate,
                health=cl_health,
            )
        )
        findings.extend(cl_findings)

    return snapshots, findings


def _render_table(headers: list[str], rows: list[list[str]]) -> str:
    widths = [len(h) for h in headers]
    for row in rows:
        for idx, cell in enumerate(row):
            widths[idx] = max(widths[idx], len(cell))
    sep = "  "
    lines = [
        sep.join(h.ljust(widths[i]) for i, h in enumerate(headers)),
        sep.join("-" * widths[i] for i in range(len(headers))),
    ]
    for row in rows:
        lines.append(sep.join(cell.ljust(widths[i]) for i, cell in enumerate(row)))
    return "\n".join(lines)


def _fmt_pct(val: float | None) -> str:
    return f"{val:.1f}%" if val is not None else "n/a"


def _fmt_bool(val: bool | None, true_label: str = "yes", false_label: str = "no") -> str:
    if val is None:
        return "n/a"
    return true_label if val else false_label


def format_human_report(report: HealthReport, only_issues: bool) -> str:
    lines: list[str] = [
        f"ESXi Host Health Snapshot  [{report.overall_status}]",
        f"Target    : {report.target.full_name} ({report.target.api_type}, build {report.target.build})",
        f"Endpoint  : {report.target_url}  (scope: {report.scope})",
        f"Timestamp : {report.generated_at}",
        "",
    ]

    # Actionable findings first so operators immediately see what needs attention.
    if report.findings:
        lines.append(f"FINDINGS ({len(report.findings)})")
        lines.append("-" * 60)
        ordered = sorted(
            report.findings,
            key=lambda f: SEVERITY_RANK.get(f.severity, 0),
            reverse=True,
        )
        for f in ordered:
            lines.append(f"[{f.severity}] {f.component}:{f.target} - {f.message}")
            lines.append(f"         Action: {f.action}")
        lines.append("")
    else:
        lines.append("FINDINGS: None (all evaluated clusters, hosts, and datastores are healthy).")
        lines.append("")

    # Clusters (HA/DRS posture)
    clusters_to_show = (
        [c for c in report.clusters if c.health != "OK"] if only_issues else report.clusters
    )
    lines.append(f"CLUSTERS / HA & DRS POSTURE ({len(report.clusters)} total)")
    if report.target.api_type == "HostAgent":
        lines.append("  Not applicable (connected directly to standalone ESXi HostAgent).")
    elif not clusters_to_show:
        lines.append("  No clusters to display.")
    else:
        c_rows = []
        for c in clusters_to_show:
            eff_hosts = (
                f"{c.num_effective_hosts}/{c.num_hosts}"
                if c.num_hosts is not None and c.num_effective_hosts is not None
                else "n/a"
            )
            c_rows.append(
                [
                    c.name,
                    c.health,
                    c.overall_status,
                    eff_hosts,
                    _fmt_bool(c.ha_enabled, "enabled", "DISABLED"),
                    c.ha_host_monitoring,
                    _fmt_bool(c.ha_admission_control, "enabled", "DISABLED"),
                    _fmt_bool(c.drs_enabled, "enabled", "disabled"),
                    c.drs_default_behavior,
                ]
            )
        lines.append(
            _render_table(
                ["Cluster", "Health", "Alarm", "Hosts", "HA", "HostMon", "AdmCtrl", "DRS", "DRSMode"],
                c_rows,
            )
        )
    lines.append("")

    # ESXi Hosts
    hosts_to_show = [h for h in report.hosts if h.health != "OK"] if only_issues else report.hosts
    lines.append(f"ESXI HOSTS ({len(report.hosts)} total)")
    if not hosts_to_show:
        lines.append("  No hosts to display.")
    else:
        h_rows = []
        for h in hosts_to_show:
            h_rows.append(
                [
                    h.name,
                    h.health,
                    h.overall_status,
                    h.connection_state,
                    h.power_state,
                    _fmt_bool(h.in_maintenance_mode, "MAINT", "no"),
                    _fmt_pct(h.cpu_usage_pct),
                    _fmt_pct(h.mem_usage_pct),
                    f"{h.product_version} ({h.product_build})",
                ]
            )
        lines.append(
            _render_table(
                ["Host", "Health", "Alarm", "Conn", "Power", "Maint", "CPU%", "Mem%", "Version"],
                h_rows,
            )
        )
    lines.append("")

    # Datastores
    ds_to_show = (
        [d for d in report.datastores if d.health != "OK"] if only_issues else report.datastores
    )
    lines.append(f"DATASTORES ({len(report.datastores)} total)")
    if not ds_to_show:
        lines.append("  No datastores to display.")
    else:
        d_rows = []
        for d in ds_to_show:
            cap_str = (
                f"{_format_bytes(d.capacity_bytes - d.free_bytes)} / {_format_bytes(d.capacity_bytes)}"
                if d.capacity_bytes is not None and d.free_bytes is not None
                else "n/a"
            )
            d_rows.append(
                [
                    d.name,
                    d.health,
                    d.overall_status,
                    d.ds_type,
                    _fmt_bool(d.accessible, "yes", "NO"),
                    d.maintenance_mode,
                    cap_str,
                    _fmt_pct(d.used_pct),
                    _fmt_pct(d.overcommit_pct),
                ]
            )
        lines.append(
            _render_table(
                ["Datastore", "Health", "Alarm", "Type", "Access", "Maint", "Used/Cap", "Used%", "Prov%"],
                d_rows,
            )
        )

    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vmware-host-health",
        description=(
            "Collect ESXi host state, datastore capacity, and vSphere HA/DRS "
            "cluster posture via govc."
        ),
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )

    conn = parser.add_argument_group("connection and authentication")
    conn.add_argument(
        "--url",
        help="vCenter or ESXi SDK URL (fallback: GOVC_URL or VSPHERE_URL).",
    )
    conn.add_argument(
        "--username",
        help="vSphere username (fallback: GOVC_USERNAME or VSPHERE_USERNAME).",
    )
    conn.add_argument(
        "--password-file",
        help="Path to file containing vSphere password (fallback: GOVC_PASSWORD or VSPHERE_PASSWORD).",
    )
    conn.add_argument(
        "--ca-certs",
        help="Path to PEM CA certificate bundle (fallback: GOVC_TLS_CA_CERTS).",
    )
    conn.add_argument(
        "--insecure",
        action="store_true",
        help="Skip TLS certificate verification (fallback: GOVC_INSECURE=1).",
    )

    scope = parser.add_argument_group("inventory scope and execution")
    scope.add_argument(
        "--datacenter",
        help="Limit inventory discovery to a specific vSphere Datacenter name.",
    )
    scope.add_argument(
        "--cluster",
        help="Limit cluster and host output to a specific Cluster name.",
    )
    scope.add_argument(
        "--govc-bin",
        default="govc",
        help="Path or executable name for the govc CLI.",
    )
    scope.add_argument(
        "--timeout",
        type=_validate_positive_int,
        default=30,
        help="Timeout in seconds per govc invocation.",
    )

    thresh = parser.add_argument_group("health thresholds and posture policy")
    thresh.add_argument(
        "--cpu-warn",
        type=_validate_pct,
        default=85.0,
        help="Host CPU utilization warning threshold (%%).",
    )
    thresh.add_argument(
        "--cpu-crit",
        type=_validate_pct,
        default=95.0,
        help="Host CPU utilization critical threshold (%%).",
    )
    thresh.add_argument(
        "--mem-warn",
        type=_validate_pct,
        default=85.0,
        help="Host memory utilization warning threshold (%%).",
    )
    thresh.add_argument(
        "--mem-crit",
        type=_validate_pct,
        default=95.0,
        help="Host memory utilization critical threshold (%%).",
    )
    thresh.add_argument(
        "--ds-warn",
        type=_validate_pct,
        default=80.0,
        help="Datastore used capacity warning threshold (%%).",
    )
    thresh.add_argument(
        "--ds-crit",
        type=_validate_pct,
        default=90.0,
        help="Datastore used capacity critical threshold (%%).",
    )
    thresh.add_argument(
        "--overcommit-warn",
        type=_validate_pct,
        default=150.0,
        help="Datastore thin-provisioning commitment warning threshold (%%).",
    )
    thresh.add_argument(
        "--require-ha",
        action="store_true",
        help="Warn even if a single-host cluster has vSphere HA disabled.",
    )
    thresh.add_argument(
        "--require-drs",
        action="store_true",
        help="Warn if vSphere DRS is disabled on a cluster.",
    )

    out = parser.add_argument_group("output")
    out.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON instead of human-readable tables.",
    )
    out.add_argument(
        "--only-issues",
        action="store_true",
        help="In text mode, show only clusters/hosts/datastores with WARN or CRITICAL health.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.cpu_warn > args.cpu_crit:
        parser.error("--cpu-warn cannot exceed --cpu-crit")
    if args.mem_warn > args.mem_crit:
        parser.error("--mem-warn cannot exceed --mem-crit")
    if args.ds_warn > args.ds_crit:
        parser.error("--ds-warn cannot exceed --ds-crit")

    govc_resolved = shutil.which(args.govc_bin)
    if not govc_resolved:
        print(
            f"ERROR: Required tool {args.govc_bin!r} was not found in PATH. "
            "Install govc (https://github.com/vmware/govmomi/tree/main/govc) "
            "or pass --govc-bin.",
            file=sys.stderr,
        )
        return EXIT_ERROR

    try:
        env, redacted_url = build_govc_env(args)
        client = GovcClient(govc_bin=govc_resolved, env=env, timeout=args.timeout)

        target = client.about()
        dc_name = args.datacenter or _first_env("GOVC_DATACENTER")
        scope_root = f"/{dc_name.strip('/')}" if dc_name else "/"

        clusters, cluster_findings = collect_clusters(client, scope_root, args.cluster, args)
        hosts, host_findings = collect_hosts(client, scope_root, args.cluster, args)
        datastores, ds_findings = collect_datastores(client, scope_root, args)
    except HealthCheckError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return EXIT_ERROR

    all_findings = cluster_findings + host_findings + ds_findings
    overall_status = _worst_severity(*(f.severity for f in all_findings))

    report = HealthReport(
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        target_url=redacted_url,
        scope=scope_root,
        overall_status=overall_status,
        target=target,
        clusters=clusters,
        hosts=hosts,
        datastores=datastores,
        findings=all_findings,
    )

    if args.json:
        print(json.dumps(asdict(report), indent=2))
    else:
        print(format_human_report(report, only_issues=args.only_issues))

    if overall_status == "CRITICAL":
        return EXIT_CRIT
    if overall_status == "WARN":
        return EXIT_WARN
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
