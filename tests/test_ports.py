from webexposure.checks.ports import PORTS, check_ports
from webexposure.findings import Status

V4 = "203.0.113.5"
V6 = "2001:db8::5"


def test_no_open_ports() -> None:
    [finding] = check_ports({V4: set(), V6: set()})

    assert finding.status is Status.PASS
    assert f"{V4} and {V6}" in finding.message


def test_open_ports() -> None:
    mysql, redis = check_ports({V4: {3306}, V6: {3306, 6379}}, 50000)

    assert mysql.status is redis.status is Status.FAIL
    assert f"Port 3306 is open at {V4} and {V6}." in mysql.message
    assert "MySQL" in mysql.message
    assert f"Port 6379 is open at {V6}." in redis.message


def test_firewall_that_accepts_everything() -> None:
    everything = {*PORTS, 50000}

    mysql, unclear = check_ports({V4: everything, V6: {3306}}, 50000)

    assert f"open at {V6}." in mysql.message
    assert unclear.status is Status.WARN
    assert f"Could not check {V4}:" in unclear.message
