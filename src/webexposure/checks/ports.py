"""Judge whether services that should stay private can be reached from the internet.

Only whether a port accepts a connection is used. Nothing is sent to the service.
"""

from webexposure.findings import Finding, Status

CHECK = "Open Ports"

DATABASE = "a database"
REMOTE_CONTROL = "remote control of the server"

# The ports that these services normally use. SSH (22) isn't in here, because many
# owners need it from everywhere and it is made for that.
PORTS = {
    23: f"Telnet, {REMOTE_CONTROL} without encryption",
    445: "Windows file sharing",
    1433: f"Microsoft SQL Server, {DATABASE}",
    1521: f"Oracle, {DATABASE}",
    2375: f"Docker, {REMOTE_CONTROL} without a password",
    3306: f"MySQL or MariaDB, {DATABASE}",
    3389: f"Remote Desktop, {REMOTE_CONTROL}",
    5432: f"PostgreSQL, {DATABASE}",
    5900: f"VNC, {REMOTE_CONTROL}",
    6379: f"Redis, {DATABASE}",
    9200: f"Elasticsearch, {DATABASE}",
    11211: f"Memcached, {DATABASE}",
    27017: f"MongoDB, {DATABASE}",
}


def check_ports(
    open_ports: dict[str, set[int]], unlikely_port: int | None = None
) -> list[Finding]:
    """Judge which of PORTS are open. The key is the address that was checked.

    unlikely_port is one that nothing should use. When that is open too, something
    on the way, such as a firewall, accepts every connection.
    """
    unclear = [a for a, ports in open_ports.items() if unlikely_port in ports]
    findings = []
    for port, service in PORTS.items():
        addresses = [
            address
            for address, ports in open_ports.items()
            if port in ports and address not in unclear
        ]
        if addresses:
            message = (
                f"Port {port} is open at {' and '.join(addresses)}. It is normally "
                f"used for {service}. Close it in the firewall, or allow only the "
                "addresses that need it. If the server belongs to your hosting "
                "company, ask them about it."
            )
            findings.append(Finding(CHECK, Status.FAIL, message))
    if unclear:
        message = (
            f"Could not check {' and '.join(unclear)}: every port seems to be open, "
            "even one that nothing uses. A firewall probably answers for the server."
        )
        findings.append(Finding(CHECK, Status.WARN, message))
    if not findings:
        message = (
            f"None of {len(PORTS)} ports for databases, remote control and file "
            f"sharing is open at {' and '.join(open_ports)}."
        )
        findings.append(Finding(CHECK, Status.PASS, message))
    return findings
