"""Windows DNS management via PowerShell.

Manages system DNS settings: get, set, backup, restore.
Requires Administrator privileges for Set-DnsClientServerAddress.
"""

from __future__ import annotations

import json
import logging
import subprocess
from datetime import datetime, timezone
from pathlib import Path

logger = logging.getLogger(__name__)


class WindowsDnsManager:
    """Manage Windows system DNS settings."""

    @staticmethod
    def _run_powershell(script: str) -> tuple[int, str, str]:
        """Run a PowerShell script and return (returncode, stdout, stderr)."""
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                capture_output=True,
                text=True,
                timeout=30,
            )
            return result.returncode, result.stdout, result.stderr
        except FileNotFoundError:
            return 1, "", "PowerShell not found"
        except subprocess.TimeoutExpired:
            return 1, "", "PowerShell timed out"

    @staticmethod
    def get_adapters() -> list[dict]:
        """Get list of network adapters with DNS info.

        Returns list of dicts with: name, description, index, status, dns_servers.
        """
        script = """
$adapters = Get-NetAdapter -Status Up | Where-Object {$_.InterfaceDescription -notlike "*Loopback*" -and $_.InterfaceDescription -notlike "*VM*"}
foreach ($a in $adapters) {
    $dns = $null
    try {
        $dnsObj = Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
        if ($dnsObj) { $dns = $dnsObj.ServerAddresses -join "," }
    } catch {}
    [PSCustomObject]@{
        Name = $a.Name
        Description = $a.InterfaceDescription
        Index = $a.ifIndex
        Status = $a.Status
        DnsServers = if ($dns) { $dns } else { "none" }
    }
}
"""
        code, stdout, stderr = WindowsDnsManager._run_powershell(script)
        if code != 0:
            logger.error("get_adapters failed: %s", stderr)
            return []

        try:
            # Convert PowerShell custom objects to JSON
            json_script = """
$adapters = Get-NetAdapter -Status Up | Where-Object {$_.InterfaceDescription -notlike "*Loopback*" -and $_.InterfaceDescription -notlike "*VM*"}
$result = @()
foreach ($a in $adapters) {
    $dns = "none"
    try {
        $dnsObj = Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
        if ($dnsObj) { $dns = ($dnsObj.ServerAddresses -join ",") }
    } catch {}
    $result += [PSCustomObject]@{
        Name = $a.Name
        Description = $a.InterfaceDescription
        Index = $a.ifIndex
        Status = $a.Status
        DnsServers = $dns
    }
}
$result | ConvertTo-Json -Compress
"""
            code2, stdout2, _ = WindowsDnsManager._run_powershell(json_script)
            if code2 == 0 and stdout2.strip():
                items = json.loads(stdout2)
                if isinstance(items, dict):
                    items = [items]
                return items
        except (json.JSONDecodeError, Exception) as e:
            logger.error("Parse adapters error: %s", e)

        return []

    @staticmethod
    def get_current_dns(interface_index: int | None = None) -> dict:
        """Get current DNS servers for an interface.

        Returns {"dns_servers": [...], "interface_index": int}.
        """
        if interface_index is not None:
            idx_arg = f" -InterfaceIndex {interface_index}"
        else:
            idx_arg = ""

        script = f"""
$dnsObj = Get-DnsClientServerAddress -AddressFamily IPv4{idx_arg} -ErrorAction SilentlyContinue | Select-Object -First 1
if ($dnsObj) {{
    $servers = ($dnsObj.ServerAddresses -join ",")
    $idx = $dnsObj.InterfaceIndex
}} else {{
    $servers = ""
    $idx = 0
}}
Write-Output "$idx`,$servers"
"""
        code, stdout, stderr = WindowsDnsManager._run_powershell(script)
        if code != 0:
            return {"dns_servers": [], "interface_index": 0}

        line = stdout.strip()
        if "," not in line:
            return {"dns_servers": [], "interface_index": 0}

        parts = line.split(",", 1)
        try:
            idx = int(parts[0].strip())
        except (ValueError, IndexError):
            idx = 0
        servers = [s.strip() for s in parts[1].split(",") if s.strip()] if len(parts) > 1 else []
        return {"dns_servers": servers, "interface_index": idx}

    @staticmethod
    def backup_current_dns() -> dict | None:
        """Backup current DNS settings. Returns backup dict or None on failure."""
        current = WindowsDnsManager.get_current_dns()
        if not current.get("dns_servers"):
            logger.warning("No DNS servers found, cannot backup")
            return None

        backup = {
            "interface_index": current["interface_index"],
            "original_dns": current["dns_servers"],
            "backup_time": datetime.now(timezone.utc).isoformat(),
        }

        # Save to file for persistence across restarts
        backup_path = Path(__file__).parent.parent.parent / "dns_backup.json"
        try:
            with backup_path.open("w", encoding="utf-8") as f:
                json.dump(backup, f, indent=2)
            logger.info("DNS backup saved to %s", backup_path)
        except OSError as e:
            logger.error("Failed to save backup: %s", e)

        return backup

    @staticmethod
    def restore_dns(backup: dict | None = None) -> bool:
        """Restore DNS settings from backup."""
        if backup is None:
            # Try to load from file
            backup_path = Path(__file__).parent.parent.parent / "dns_backup.json"
            if backup_path.exists():
                try:
                    with backup_path.open("r") as f:
                        backup = json.load(f)
                except Exception:
                    return False
            else:
                return False

        interface_index = backup.get("interface_index")
        original_dns = backup.get("original_dns", [])
        if not interface_index or not original_dns:
            return False

        servers_arg = ",".join(f'"{s}"' for s in original_dns)
        script = f"""
Set-DnsClientServerAddress -InterfaceIndex {interface_index} -ServerAddresses @({servers_arg}) -ErrorAction Stop
"""
        code, stdout, stderr = WindowsDnsManager._run_powershell(script)
        if code != 0:
            logger.error("Restore failed: %s", stderr)
            return False

        # Remove backup file
        backup_path = Path(__file__).parent.parent.parent / "dns_backup.json"
        try:
            backup_path.unlink(missing_ok=True)
        except OSError:
            pass

        logger.info("DNS restored to %s", original_dns)
        return True

    @staticmethod
    def set_dns(interface_index: int | None = None, dns_servers: list[str] | None = None) -> bool:
        """Set DNS server addresses for an interface.

        Requires Administrator privileges.
        """
        if dns_servers is None:
            dns_servers = ["127.0.0.1"]

        if interface_index is None:
            # Auto-detect first active adapter
            adapters = WindowsDnsManager.get_adapters()
            if not adapters:
                logger.error("No adapters found")
                return False
            interface_index = adapters[0]["Index"]

        servers_arg = ",".join(f'"{s}"' for s in dns_servers)
        script = f"""
try {{
    Set-DnsClientServerAddress -InterfaceIndex {interface_index} -ServerAddresses @({servers_arg}) -ErrorAction Stop
    Write-Output "OK"
}} catch {{
    Write-Error $_.Exception.Message
    exit 1
}}
"""
        code, stdout, stderr = WindowsDnsManager._run_powershell(script)
        if code != 0:
            logger.error("Set DNS failed (code %d): %s", code, stderr)
            # Check if it's an admin issue
            if "admin" in stderr.lower() or "elevated" in stderr.lower():
                logger.error("Administrator privileges required")
            return False

        logger.info("DNS set to %s on interface %d", dns_servers, interface_index)
        return True

    @staticmethod
    def is_dns_manager_active(interface_index: int | None = None) -> bool:
        """Check if 127.0.0.1 is set as the DNS server."""
        current = WindowsDnsManager.get_current_dns(interface_index)
        servers = current.get("dns_servers", [])
        return "127.0.0.1" in servers

    @staticmethod
    def needs_admin() -> bool:
        """Check if running with admin privileges."""
        script = """
$principal = [Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
"""
        code, stdout, _ = WindowsDnsManager._run_powershell(script)
        return stdout.strip().lower() != "true"
