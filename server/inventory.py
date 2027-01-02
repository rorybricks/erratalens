# SPDX-License-Identifier: Apache-2.0
"""Optional host facts and major-release maintenance dates."""
from datetime import date, datetime, timedelta, timezone
from ipaddress import ip_address

# Standard maintenance only. See the vendor links in the host view.
MAINTENANCE_END = {"8": date(2029, 5, 31), "9": date(2032, 5, 31), "10": date(2035, 5, 31)}
DEBIAN_LTS_END = {"12": date(2028, 6, 30), "13": date(2030, 6, 30)}
# Ubuntu distro-info-data, ubuntu.csv eol column (excludes Ubuntu Pro).
UBUNTU_END = {"22.04": date(2027, 6, 1), "24.04": date(2029, 5, 31), "26.04": date(2031, 5, 29)}
STREAM_END = {"9": date(2027, 5, 31), "10": date(2030, 5, 31)}
VENDORS = {
    "rocky": ("Rocky Linux", "https://wiki.rockylinux.org/rocky/version/"),
    "centos": ("CentOS Stream", "https://www.centos.org/centos-stream/"),
    "ubuntu": ("Ubuntu", "https://ubuntu.com/about/release-cycle"),
    "debian": ("Debian", "https://www.debian.org/releases/"),
    "almalinux": ("AlmaLinux", "https://wiki.almalinux.org/release-notes/"),
    "rhel": ("RHEL", "https://access.redhat.com/support/policy/updates/errata"),
}
TEXT_LIMITS = {"crypto_policy": 128, "hostname": 253, "collector_version": 64, "virtualization": 128, "latest_kernel": 256}
LIMITS = {"certificate_expiry": 2**34, "root_inode_percent": 100, "failed_services": 1000000,
          "cpu_count": 10**6, "package_count": 10**8, "memory_bytes": 2**63,
          "uptime_seconds": 2**32, "last_upgrade": 2**34}


def validate_inventory(data):
    if not isinstance(data, dict):
        raise ValueError("Invalid inventory")
    for key, value in data.items():
        if key in TEXT_LIMITS:
            valid = (isinstance(value, str) and 0 < len(value) <= TEXT_LIMITS[key]
                     and value.isprintable() and bool(value.strip()))
        elif key in LIMITS:
            valid = type(value) is int and 0 <= value <= LIMITS[key]
        elif key in ("firewalld_active", "ssh_root_login", "ssh_password_auth", "time_synced"):
            valid = type(value) is bool
        elif key == "selinux":
            valid = value in ("Disabled", "Enforcing", "Permissive")
        elif key == "root_disk":
            valid = (isinstance(value, dict) and set(value) == {"used", "total"}
                     and all(type(n) is int for n in value.values())
                     and 0 <= value["used"] <= value["total"] <= 2**63 and value["total"] > 0)
        elif key == "addresses":
            valid = isinstance(value, list) and len(value) <= 32
            if valid:
                for address in value:
                    if not isinstance(address, str) or "%" in address or len(address) > 45:
                        raise ValueError("Invalid inventory address")
                    try:
                        ip_address(address)
                    except ValueError:
                        raise ValueError("Invalid inventory address") from None
        else:
            raise ValueError("Unexpected inventory field")
        if not valid:
            raise ValueError("Invalid inventory field")
    return data


def describe(report, observed, current):
    info = dict(report.get("inventory", {}))
    if "uptime_seconds" in info and info["uptime_seconds"] <= observed.timestamp():
        seconds = info["uptime_seconds"]
        info["uptime"] = f"{seconds // 86400}d {seconds // 3600 % 24}h {seconds // 60 % 60}m"
        info["boot"] = (observed - timedelta(seconds=seconds)).strftime("%Y-%m-%d %H:%M")
    if "last_upgrade" in info:
        upgraded = datetime.fromtimestamp(info["last_upgrade"], timezone.utc)
        if upgraded <= observed:
            info["upgrade_date"] = upgraded.strftime("%Y-%m-%d %H:%M")
            info["patch_age"] = (observed - upgraded).days
    vendor = VENDORS.get(report.get("os_id"))
    version = report.get("os_version", "")
    ubuntu = report.get("os_id") == "ubuntu"
    release = version if ubuntu else version.split(".")[0]
    debian = report.get("os_id") == "debian"
    dates = DEBIAN_LTS_END if debian else MAINTENANCE_END
    if ubuntu:
        dates = UBUNTU_END
    elif report.get("os_id") == "centos":
        dates = STREAM_END
    if vendor and release in dates:
        end = dates[release]
        days = (end - current.date()).days
        info["lifecycle"] = dict(name=f"{vendor[0]} {release}", url=vendor[1], end=end.isoformat(),
                                 days=days, scope="LTS" if debian else "standard support", status="Ended" if days < 0 else
                                 "Ending soon" if days <= 180 else "In maintenance window")
    return info
