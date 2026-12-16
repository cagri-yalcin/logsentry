"""Detection thresholds. Defaults are conservative; all are CLI-tunable."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field


@dataclass
class Config:
    ssh_bruteforce: int = 10          # failed logins from one IP
    ssh_success_after: int = 5        # failures before a success that we flag as critical
    ssh_enum_users: int = 5           # distinct invalid usernames from one IP
    ssh_distributed_ips: int = 5      # distinct IPs failing on the same username
    web_404_burst: int = 50           # 4xx responses from one IP inside the window
    web_404_window_s: int = 300
    web_flood: int = 300              # requests from one IP inside the window
    web_flood_window_s: int = 60
    web_login_bruteforce: int = 20    # POSTs to login endpoints from one IP
    ignore: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = field(default_factory=list)

    def ignored(self, ip: str) -> bool:
        if not self.ignore:
            return False
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self.ignore)

    @staticmethod
    def parse_networks(values: list[str]) -> list:
        return [ipaddress.ip_network(v, strict=False) for v in values]
