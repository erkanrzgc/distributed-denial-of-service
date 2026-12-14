import json
import socket
import sys

from utils import network as network_module
from utils.network import NetworkInterface, get_default_interface, get_interfaces, resolve_host


class Result:
    def __init__(self, returncode: int = 0, stdout: str = "") -> None:
        self.returncode = returncode
        self.stdout = stdout


def test_get_interfaces_parses_ip_json(monkeypatch):
    monkeypatch.setitem(sys.modules, "netifaces", None)
    payload = json.dumps(
        [
            {
                "ifname": "eth0",
                "address": "aa:bb:cc:dd:ee:ff",
                "operstate": "UP",
                "addr_info": [{"family": "inet", "local": "10.0.0.2"}],
            },
            {"ifname": "lo", "operstate": "UNKNOWN", "addr_info": [{"family": "inet", "local": "127.0.0.1"}]},
            {"ifname": "eth1", "operstate": "DOWN", "addr_info": []},
        ]
    )
    monkeypatch.setattr(network_module.subprocess, "run", lambda *args, **kwargs: Result(returncode=0, stdout=payload))
    interfaces = get_interfaces()
    assert [iface.name for iface in interfaces] == ["eth0", "lo"]
    assert interfaces[0].ip == "10.0.0.2"
    assert interfaces[0].mac == "aa:bb:cc:dd:ee:ff"
    assert interfaces[0].is_up is True
    assert interfaces[1].is_up is False


def test_get_interfaces_falls_back_to_hostname(monkeypatch):
    monkeypatch.setitem(sys.modules, "netifaces", None)

    def broken(*args, **kwargs):
        raise OSError("ip missing")

    monkeypatch.setattr(network_module.subprocess, "run", broken)
    monkeypatch.setattr(network_module.socket, "gethostname", lambda: "host")
    monkeypatch.setattr(network_module.socket, "gethostbyname", lambda host: "10.1.1.1")
    interfaces = get_interfaces()
    assert interfaces == [NetworkInterface(name="default", ip="10.1.1.1", mac="unknown", is_up=True)]


def test_get_interfaces_falls_back_to_loopback(monkeypatch):
    monkeypatch.setitem(sys.modules, "netifaces", None)
    monkeypatch.setattr(network_module.subprocess, "run", lambda *args, **kwargs: Result(returncode=1, stdout=""))

    def broken(host):
        raise OSError("no dns")

    monkeypatch.setattr(network_module.socket, "gethostbyname", broken)
    interfaces = get_interfaces()
    assert interfaces[0].name == "lo"
    assert interfaces[0].ip == "127.0.0.1"


def test_get_default_interface_prefers_non_loopback(monkeypatch):
    monkeypatch.setattr(
        network_module,
        "get_interfaces",
        lambda: [
            NetworkInterface("lo", "127.0.0.1", "", True),
            NetworkInterface("eth0", "10.0.0.2", "aa", True),
        ],
    )
    interface = get_default_interface()
    assert interface is not None and interface.name == "eth0"


def test_get_default_interface_falls_back_to_loopback_and_none(monkeypatch):
    monkeypatch.setattr(network_module, "get_interfaces", lambda: [NetworkInterface("lo", "127.0.0.1", "", True)])
    interface = get_default_interface()
    assert interface is not None and interface.name == "lo"
    monkeypatch.setattr(network_module, "get_interfaces", lambda: [])
    assert get_default_interface() is None


def test_resolve_host_prefers_ipv4(monkeypatch):
    monkeypatch.setattr(
        network_module.socket,
        "getaddrinfo",
        lambda *args, **kwargs: [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 80, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 80)),
        ],
    )
    assert resolve_host("example.test", 80) == ("127.0.0.1", 80)


def test_resolve_host_returns_input_when_no_ipv4(monkeypatch):
    monkeypatch.setattr(
        network_module.socket,
        "getaddrinfo",
        lambda *args, **kwargs: [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 443, 0, 0))],
    )
    assert resolve_host("::1", 443) == ("::1", 443)


def test_resolve_host_handles_dns_errors(monkeypatch):
    def broken(*args, **kwargs):
        raise socket.gaierror("nxdomain")

    monkeypatch.setattr(network_module.socket, "getaddrinfo", broken)
    assert resolve_host("missing.invalid", 8080) == ("missing.invalid", 8080)
