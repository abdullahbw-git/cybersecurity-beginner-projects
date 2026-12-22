
import ipaddress
import re
import socket
import subprocess

from concurrent.futures import ThreadPoolExecutor
import psutil


def get_local_network():

    """
    Identify the IPv4 network used by the active
    default route.
    """

    probe = socket.socket(
        socket.AF_INET,
        socket.SOCK_DGRAM
    )

    try:

        # A UDP route lookup. No application data is sent.
        probe.connect(("192.0.2.1", 80))

        local_ip = probe.getsockname()[0]

    finally:

        probe.close()

    interface_data = psutil.net_if_addrs()

    for addresses in interface_data.values():

        ipv4 = None

        for address in addresses:

            if (
                address.family == socket.AF_INET
                and address.address == local_ip
            ):

                ipv4 = address
                break

        if ipv4 is None:
            continue

        if not ipv4.netmask:
            raise RuntimeError("Network mask unavailable.")

        network = ipaddress.IPv4Network(
            f"{ipv4.address}/{ipv4.netmask}",
            strict=False
        )

        if not network.is_private:
            raise RuntimeError(
                "Refusing discovery outside a private IPv4 network."
            )

        # Keep the discovery scan within a small home subnet.
        if network.num_addresses > 256:
            raise RuntimeError(
                "Subnet is larger than the configured discovery limit."
            )

        # Find this interface's MAC address.
        mac_address = None

        link_family = getattr(psutil, "AF_LINK", None)

        if link_family is not None:

            for address in addresses:

                if address.family == link_family:

                    value = address.address

                    if value and len(value) >= 11:
                        mac_address = value.replace("-", ":").upper()

        return local_ip, mac_address, network

    raise RuntimeError(
        "Could not identify the active local Wi-Fi interface."
    )


def ping_host(address):

    """
    Check one address on the discovered local subnet.
    No TCP or UDP ports are scanned.
    """

    command = [
        "ping",
        "-n", "1",
        "-w", "400",
        str(address)
    ]

    try:

        result = subprocess.run(
            command,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2,
            check=False,
            creationflags=getattr(
                subprocess,
                "CREATE_NO_WINDOW",
                0
            )
        )

        return result.returncode == 0

    except (subprocess.TimeoutExpired, OSError):

        return False


def get_arp_table():

    """
    Read Windows' local ARP neighbor table.
    """

    result = subprocess.run(
        ["arp", "-a"],
        capture_output=True,
        text=True,
        timeout=5,
        check=False
    )

    devices = {}

    pattern = re.compile(
        r"^\s*(\d{1,3}(?:\.\d{1,3}){3})"
        r"\s+([0-9a-f]{2}(?:-[0-9a-f]{2}){5})"
        r"\s+(dynamic|static)",
        re.IGNORECASE
    )

    for line in result.stdout.splitlines():

        match = pattern.match(line)

        if match:

            ip = match.group(1)

            mac = match.group(2).replace("-", ":").upper()

            devices[ip] = mac

    return devices


def discover_local_devices():

    """
    Discover responding devices only on the active
    private IPv4 subnet.
    """

    local_ip, local_mac, network = get_local_network()

    candidates = [
        ip for ip in network.hosts()
        if str(ip) != local_ip
    ]

    responsive = []

    with ThreadPoolExecutor(max_workers=48) as executor:

        results = executor.map(
            ping_host,
            candidates
        )

        for address, is_reachable in zip(candidates, results):

            if is_reachable:
                responsive.append(str(address))

    # Include the monitoring computer itself.
    responsive.append(local_ip)

    arp_table = get_arp_table()

    observations = []

    for address in sorted(set(responsive)):

        observations.append({
            "ip": address,
            "mac": (
                local_mac
                if address == local_ip
                else arp_table.get(address)
            ),
            "is_self": address == local_ip
        })

    return {
        "network": str(network),
        "local_ip": local_ip,
        "devices": observations
    }
