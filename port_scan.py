import socket
import threading
import concurrent.futures
import ipaddress
import time
import sys
import json
import csv
import subprocess
import platform
from datetime import datetime
from typing import Optional, Tuple, List
from dataclasses import dataclass
from enum import Enum

# 常见端口服务识别（增强信息展示）
COMMON_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    69: "TFTP", 80: "HTTP", 110: "POP3", 111: "RPCBind", 135: "MSRPC",
    139: "NetBIOS", 143: "IMAP", 161: "SNMP", 389: "LDAP", 443: "HTTPS",
    445: "SMB", 514: "Syslog", 873: "Rsync", 993: "IMAPS", 995: "POP3S",
    1080: "Socks5", 1433: "MSSQL", 1521: "Oracle", 2049: "NFS",
    2181: "Zookeeper", 2375: "Docker", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5632: "PcAnywhere", 5900: "VNC", 6379: "Redis",
    7001: "WebLogic", 8080: "HTTP-Proxy", 8443: "HTTPS-Alt", 8686: "SunJSSE",
    8888: "HTTP-Alt", 9000: "FastCGI", 9043: "WebSphere", 9060: "WebSphere",
    9090: "WebSM", 9200: "Elasticsearch", 10051: "Zabbix", 11211: "Memcached",
    27017: "MongoDB", 27018: "MongoDB-Shard", 50000: "SAP", 50070: "Hadoop"
}

# HTTP 服务 Banner 关键字
HTTP_BANNER_KEYWORDS = ["Server:", "HTTP/", "nginx", "apache", "IIS", "lighttpd"]

# 服务指纹识别规则
SERVICE_FINGERPRINTS = {
    "SSH": ["ssh", "openssh", "dropbear", "libssh"],
    "FTP": ["220 ", "ftp", "vsftpd", "proftpd", "filezilla"],
    "SMTP": ["220 ", "smtp", "postfix", "sendmail", "exim"],
    "HTTP": ["HTTP/", "Server:", "nginx", "apache", "iis"],
    "HTTPS": ["HTTP/", "Server:"],
    "POP3": ["+OK", "pop3", "dovecot", "courier"],
    "IMAP": ["* OK", "imap", "dovecot", "cyrus"],
    "MySQL": ["mysql", "mariadb"],
    "Redis": ["redis"],
    "MongoDB": ["mongodb"],
    "PostgreSQL": ["postgresql"],
    "RDP": ["rdp", "mstsc"],
}

# TTL 值与操作系统映射（常见初始 TTL 值）
TTL_OS_MAP = {
    # Windows 系列
    32: ("Windows", "95/98/NT"),
    64: ("Windows", "7/8/10/11/Server 2008+"),
    128: ("Windows", "XP/2000/2003"),
    # Linux 系列
    64: ("Linux", "Kernel 2.4+"),
    255: ("Linux", "Kernel 2.6+"),
    # Cisco/网络设备
    255: ("Cisco", "IOS"),
    254: ("Cisco", "IOS"),
    # macOS/iOS
    64: ("macOS", "OS X"),
    255: ("macOS", "OS X"),
    # FreeBSD
    64: ("FreeBSD", ""),
    255: ("FreeBSD", ""),
    # 其他
    60: ("Solaris", ""),
    255: ("Solaris", ""),
    64: ("AIX", ""),
    254: ("AIX", ""),
}

# 端口组合与操作系统关联
PORT_OS_SIGNATURES = {
    # Windows 特征端口
    (135, 139, 445): ("Windows", "SMB/RPC enabled"),
    (135, 139): ("Windows", "File Sharing"),
    (3389,): ("Windows", "Remote Desktop"),
    (135, 445): ("Windows", "RPC/SMB"),
    # Linux 特征端口
    (22, 80, 443): ("Linux", "Web/SSH"),
    (111, 2049): ("Linux/Unix", "NFS"),
    (22, 111): ("Linux/Unix", "SSH/RPC"),
    # macOS 特征端口
    (548, 631): ("macOS", "AFP/Printing"),
}

# Banner 中的 OS 关键字
BANNER_OS_KEYWORDS = {
    "windows": "Windows",
    "win32": "Windows",
    "microsoft": "Windows",
    "iis": "Windows",
    "linux": "Linux",
    "ubuntu": "Linux",
    "debian": "Linux",
    "centos": "Linux",
    "redhat": "Linux",
    "rhel": "Linux",
    "fedora": "Linux",
    "arch": "Linux",
    "alma": "Linux",
    "rocky": "Linux",
    "freebsd": "FreeBSD",
    "openbsd": "OpenBSD",
    "netbsd": "NetBSD",
    "macos": "macOS",
    "os x": "macOS",
    "darwin": "macOS",
    "cisco": "Cisco",
    "juniper": "Juniper",
    "f5": "F5",
    "docker": "Docker",
    "kernel": "Linux",
    "unix": "Unix",
    "sunos": "Solaris",
    "aix": "AIX",
    "hp-ux": "HP-UX",
}


class PortStatus(Enum):
    """端口状态枚举"""
    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"
    TIMEOUT = "timeout"


@dataclass
class ScanResult:
    """扫描结果数据类"""
    ip: str
    port: int
    status: PortStatus
    service: str
    banner: str = ""
    os: str = ""
    os_version: str = ""
    timestamp: float = time.time()

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "port": self.port,
            "status": self.status.value,
            "service": self.service,
            "banner": self.banner,
            "os": self.os,
            "os_version": self.os_version,
            "timestamp": datetime.fromtimestamp(self.timestamp).strftime("%Y-%m-%d %H:%M:%S")
        }


def print_banner():
    text = r'''\033[32m
 /$$$$$$$                       /$$          /$$$$$$
| $$__  $$                     | $$         /$$__  $$
| $$  \ $$ /$$$$$$   /$$$$$$  /$$$$$$      | $$  \__/  /$$$$$$$  /$$$$$$  /$$$$$$$
| $$$$$$$//$$__  $$ /$$__  $$|_  $$_/      |  $$$$$$  /$$_____/ |____  $$| $$__  $$
| $$____/| $$  \ $$| $$  \__/  | $$         \____  $$| $$        /$$$$$$$| $$  \ $$
| $$     | $$  | $$| $$        | $$ /$$     /$$  \ $$| $$       /$$__  $$| $$  | $$
| $$     |  $$$$$$/| $$        |  $$$$/    |  $$$$$$/|  $$$$$$$|  $$$$$$$| $$  | $$
|__/      \______/ |__/         \___//$$$$$$\______/  \_______/ \_______/|__/  |__/
                                    |______/
                                                                   \033[0m\033[31m
[*] By: seventeenss
[*] Github: https://github.com/seventeens
[*] Enhanced Port Scanner v2.0
\033[0m'''
    print(text)


def get_ttl_from_ping(ip: str) -> Optional[int]:
    """从 ping 响应中提取 TTL 值"""
    try:
        param = '-n' if platform.system().lower() == 'windows' else '-c'
        result = subprocess.run(
            ['ping', param, '1', ip],
            capture_output=True,
            text=True,
            timeout=3,
            encoding='gbk' if platform.system().lower() == 'windows' else 'utf-8'
        )

        output = result.stdout + result.stderr

        # Windows TTL 提取
        if platform.system().lower() == 'windows':
            import re
            match = re.search(r'TTL[=:](\d+)', output, re.IGNORECASE)
            if match:
                return int(match.group(1))
        else:
            # Linux/Unix TTL 提取
            import re
            match = re.search(r'ttl[=:](\d+)', output, re.IGNORECASE)
            if match:
                return int(match.group(1))
    except Exception:
        pass
    return None


def detect_os_by_ttl(ttl: Optional[int]) -> Tuple[str, str]:
    """根据 TTL 值推测操作系统"""
    if not ttl or ttl <= 0:
        return ("Unknown", "")

    # TTL 值随路由跳数衰减，匹配最接近的初始值
    # 常见初始 TTL: 32, 64, 128, 255
    possible_initial = [32, 64, 128, 255]

    for initial in possible_initial:
        if ttl <= initial:
            if initial in TTL_OS_MAP:
                return TTL_OS_MAP[initial]

    return ("Unknown", f"TTL={ttl}")


def detect_os_by_ports(open_ports: List[int]) -> Tuple[str, str]:
    """根据开放端口组合推测操作系统"""
    if not open_ports:
        return ("Unknown", "")

    port_set = set(open_ports)

    # 检查精确匹配
    for signature_ports, (os_name, os_ver) in PORT_OS_SIGNATURES.items():
        if set(signature_ports).issubset(port_set):
            return (os_name, os_ver)

    # 检查特征端口
    if 3389 in port_set or 135 in port_set:
        return ("Windows", "Windows Ports")
    if 445 in port_set and 139 in port_set:
        return ("Windows", "SMB/RPC")
    if 2049 in port_set or 111 in port_set:
        return ("Linux/Unix", "NFS/RPC")
    if 22 in port_set and 80 in port_set:
        return ("Linux", "Common Linux")

    return ("Unknown", "")


def detect_os_by_banner(banners: List[str]) -> Tuple[str, str]:
    """根据 Banner 信息识别操作系统"""
    if not banners:
        return ("Unknown", "")

    combined = " ".join(banners).lower()

    # 优先匹配完整系统信息
    for keyword, os_name in BANNER_OS_KEYWORDS.items():
        if keyword in combined:
            # 尝试提取版本信息
            version = ""
            if "ubuntu" in combined:
                import re
                ver_match = re.search(r'ubuntu[\s\-]*(\d+\.\d+)', combined)
                if ver_match:
                    version = ver_match.group(1)
            elif "centos" in combined:
                import re
                ver_match = re.search(r'centos[\s\-]*(\d+\.\d+|\d+)', combined)
                if ver_match:
                    version = ver_match.group(1)
            return (os_name, version)

    return ("Unknown", "")


def grab_snmp_sysinfo(ip: str, timeout: float = 3.0) -> dict:
    """通过 SNMP 获取系统信息（需要 snmpwalk 或类似工具）"""
    info = {"sysDescr": "", "sysName": "", "sysLocation": ""}
    try:
        # 尝试使用 snmpwalk（如果可用）
        result = subprocess.run(
            ["snmpwalk", "-v2c", "-c", "public", ip, "1.3.6.1.2.1.1.1"],
            capture_output=True,
            text=True,
            timeout=timeout
        )
        if result.returncode == 0:
            info["sysDescr"] = result.stdout.strip()
    except Exception:
        pass
    return info


def get_http_server_info(ip: str, port: int = 80, timeout: float = 3.0) -> dict:
    """获取 HTTP 服务器的详细信息"""
    info = {"server": "", "powered_by": "", "kernel": ""}
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((ip, port)) == 0:
                s.send(b"GET / HTTP/1.1\r\nHost: " + ip.encode() + b"\r\n\r\n")
                response = s.recv(4096).decode('utf-8', errors='ignore')

                for line in response.split('\n'):
                    line_lower = line.lower()
                    if 'server:' in line_lower:
                        info["server"] = line.split(':', 1)[1].strip()
                    if 'x-powered-by:' in line_lower:
                        info["powered_by"] = line.split(':', 1)[1].strip()
                    if 'kernel' in line_lower or 'linux' in line_lower:
                        import re
                        kernel_match = re.search(r'kernel\s+([\d.]+)', line_lower)
                        if kernel_match:
                            info["kernel"] = kernel_match.group(1)
    except Exception:
        pass
    return info


def get_ssh_version(ip: str, port: int = 22, timeout: float = 3.0) -> str:
    """获取 SSH 版本信息（包含 OS 信息）"""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((ip, port)) == 0:
                banner = s.recv(256).decode('utf-8', errors='ignore').strip()
                return banner
    except Exception:
        pass
    return ""


def detect_os_enhanced(ip: str, open_ports: List[int], banners: List[str]) -> Tuple[str, str]:
    """增强型 OS 识别"""
    os_candidates = []
    extra_info = []

    # 1. SSH Banner 识别（通常包含 OS 信息）
    if 22 in open_ports:
        ssh_banner = get_ssh_version(ip)
        if ssh_banner:
            banners.append(ssh_banner)
            if "ssh" in ssh_banner.lower():
                import re
                # 提取 OS 版本
                os_match = re.search(r'(FreeBSD|NetBSD|OpenBSD|SunOS|Darwin)', ssh_banner, re.IGNORECASE)
                if os_match:
                    os_candidates.append((os_match.group(1), "", 4))

    # 2. HTTP Server 头识别
    for http_port in [80, 443, 8080, 8443]:
        if http_port in open_ports:
            http_info = get_http_server_info(ip, http_port)
            if http_info["server"]:
                extra_info.append(f"Server: {http_info['server']}")
            if http_info["kernel"]:
                return ("Linux", f"Kernel {http_info['kernel']}")

    # 3. SNMP 识别（如果开放）
    if 161 in open_ports:
        snmp_info = grab_snmp_sysinfo(ip)
        if snmp_info["sysDescr"]:
            banners.append(snmp_info["sysDescr"])

    # 4. Banner 分析
    banner_os, banner_ver = detect_os_by_banner(banners)
    if banner_os != "Unknown":
        os_candidates.append((banner_os, banner_ver, 3))

    # 5. TTL 分析
    ttl = get_ttl_from_ping(ip)
    ttl_os, ttl_ver = detect_os_by_ttl(ttl)
    if ttl_os != "Unknown":
        os_candidates.append((ttl_os, ttl_ver, 2))

    # 6. 端口分析
    port_os, port_ver = detect_os_by_ports(open_ports)
    if port_os != "Unknown":
        os_candidates.append((port_os, port_ver, 1))

    # 按置信度排序
    os_candidates.sort(key=lambda x: x[2], reverse=True)

    if os_candidates:
        primary_os = os_candidates[0][0]
        version_str = os_candidates[0][1]

        # 合并额外信息
        if extra_info:
            extra_str = " | ".join(extra_info[:2])
            if version_str:
                version_str = f"{version_str} | {extra_str}"
            else:
                version_str = extra_str

        return (primary_os, version_str)

    return ("Unknown", "")


def detect_os(ip: str, open_ports: List[int], banners: List[str]) -> Tuple[str, str]:
    """综合识别操作系统（优先级：Banner > TTL > 端口）"""
    return detect_os_enhanced(ip, open_ports, banners)


def check_host_alive(ip: str, timeout: float = 2.0) -> bool:
    """检查主机是否存活（ICMP Echo / TCP Ping）"""
    # 先尝试 ICMP ping（需要管理员权限）
    try:
        param = '-n' if platform.system().lower() == 'windows' else '-c'
        result = subprocess.run(
            ['ping', param, '1', '-w', str(int(timeout * 1000)), ip],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout + 1
        )
        if result.returncode == 0:
            return True
    except Exception:
        pass

    # ICMP 失败尝试 TCP Ping（连接常见端口）
    common_ports = [80, 443, 22, 3389, 445]
    for port in common_ports:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.5)
                if s.connect_ex((ip, port)) == 0:
                    return True
        except Exception:
            continue
    return False


def get_service_fingerprint(port: int, banner: str) -> str:
    """根据 Banner 识别服务"""
    if not banner:
        return COMMON_SERVICES.get(port, "Unknown")

    banner_lower = banner.lower()
    for service, keywords in SERVICE_FINGERPRINTS.items():
        if any(kw in banner_lower for kw in keywords):
            return service
    return COMMON_SERVICES.get(port, "Unknown")


def grab_banner(ip: str, port: int, timeout: float = 2.0) -> str:
    """抓取服务 Banner"""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((ip, port)) == 0:
                s.send(b"HEAD / HTTP/1.0\r\n\r\n")
                s.send(b"\r\n")
                try:
                    banner = s.recv(1024).decode('utf-8', errors='ignore').strip()
                    # 清理 Banner，只保留前 200 字符
                    return banner[:200] if banner else ""
                except Exception:
                    return ""
    except Exception:
        pass
    return ""


def verify_port(ip: str, port: int, timeout: float = 1.0) -> bool:
    """二次验证端口是否开放（降低误报）"""
    try:
        # 使用不同的超时时间进行二次验证
        for t in [timeout, timeout * 1.5]:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(t)
                if s.connect_ex((ip, port)) == 0:
                    # 尝试发送和接收数据进一步验证
                    try:
                        s.send(b"\r\n")
                        s.recv(1)
                    except Exception:
                        pass
                    return True
    except Exception:
        pass
    return False


def parse_targets(target_input: str) -> list[str]:
    """
    解析目标输入，支持：
    - 单个 IP：192.168.1.1
    - IP 范围：192.168.1.1-192.168.1.100
    - CIDR：192.168.1.0/24
    - 多目标：192.168.1.1,192.168.1.2,10.0.0.0/24
    """
    targets = []
    target_input = target_input.strip()

    # 处理逗号分隔的多目标
    for part in target_input.split(','):
        part = part.strip()
        if not part:
            continue

        # 处理 CIDR 格式
        if '/' in part:
            try:
                network = ipaddress.ip_network(part, strict=False)
                targets.extend(str(ip) for ip in network.hosts())
                continue
            except ValueError:
                pass

        # 处理 IP 范围格式 (start-end)
        if '-' in part and not part.endswith(']'):
            parts = part.split('-')
            if len(parts) == 2:
                try:
                    start_ip = ipaddress.IPv4Address(parts[0].strip())
                    end_ip = ipaddress.IPv4Address(parts[1].strip())
                    for ip_int in range(int(start_ip), int(end_ip) + 1):
                        targets.append(str(ipaddress.IPv4Address(ip_int)))
                    continue
                except ValueError:
                    pass

        # 单个 IP
        try:
            ip_obj = ipaddress.ip_address(part)
            targets.append(str(ip_obj))
        except ValueError:
            raise ValueError(f"无效的目标地址: {part}")

    return sorted(set(targets))


def validate_input(prompt: str) -> str:
    """验证用户输入"""
    print(f"\033[34m[*] {prompt}\033[0m", end="")
    return input().strip()


def load_ports() -> list[int]:
    """加载端口字典文件"""
    print("\n" + "=" * 50)
    print("\033[34m[*] 请选择端口字典文件\033[0m")
    print("=" * 50)
    print("1、top100.txt")
    print("2、top1000.txt")
    print("3、web_port.txt")
    print("4、常见rce.txt")
    print("5、精简端口.txt")
    print("6、自定义端口范围 (如: 1-1000 或 80,443,8080)")
    print("=" * 50)

    choice = input("\033[34m[*] 请选择：\033[0m").strip()

    if choice == "6":
        # 自定义端口范围
        custom_input = input("\033[34m[*] 请输入端口范围（如 1-1000 或 80,443,8080）：\033[0m").strip()
        ports = []
        try:
            # 处理逗号分隔
            for part in custom_input.split(','):
                part = part.strip()
                if '-' in part:
                    start, end = part.split('-')
                    ports.extend(range(int(start), int(end) + 1))
                else:
                    ports.append(int(part))
        except ValueError:
            print("\033[31m[!] 端口范围格式错误\033[0m")
            sys.exit(1)
        valid_ports = sorted({p for p in ports if 1 <= p <= 65535})
    else:
        file_map = {
            "1": "top100.txt",
            "2": "top1000.txt",
            "3": "web_port.txt",
            "4": "常见rce.txt",
            "5": "精简端口.txt"
        }

        if choice not in file_map:
            print("\033[31m[!] 输入错误，退出程序\033[0m")
            sys.exit(1)

        filename = file_map[choice]
        try:
            with open(f'./{filename}', 'r', encoding='utf-8') as f:
                content = f.read().strip()
                if not content:
                    raise ValueError("文件内容为空")
                ports = [int(p.strip()) for p in content.split(',') if p.strip().isdigit()]
        except FileNotFoundError:
            print(f"\033[31m[!] 文件未找到：{filename}\033[0m")
            sys.exit(1)
        except Exception as e:
            print(f"\033[31m[!] 文件读取失败：{e}\033[0m")
            sys.exit(1)

        valid_ports = sorted({p for p in ports if 1 <= p <= 65535})
        invalid_count = len(ports) - len(valid_ports)
        if invalid_count:
            print(f"\033[33m[!] 忽略 {invalid_count} 个无效端口（超出 1-65535 范围）\033[0m")

    if not valid_ports:
        print("\033[31m[!] 未从文件中解析出有效端口\033[0m")
        sys.exit(1)

    print(f"\033[34m[*] 成功加载 {len(valid_ports)} 个目标端口\033[0m")
    return valid_ports


def get_scan_options() -> dict:
    """获取扫描选项"""
    print("\n" + "=" * 50)
    print("\033[34m[*] 扫描选项配置\033[0m")
    print("=" * 50)

    options = {
        'verify': True,
        'banner_grab': True,
        'host_check': True,
        'output_format': 'txt'
    }

    # 是否进行存活检测
    check_alive = input("\033[34m[*] 是否进行主机存活检测？(Y/n)：\033[0m").strip().lower()
    options['host_check'] = check_alive != 'n'

    # 是否进行二次验证
    verify = input("\033[34m[*] 是否进行端口二次验证（降低误报）？(Y/n)：\033[0m").strip().lower()
    options['verify'] = verify != 'n'

    # 是否抓取 Banner
    banner = input("\033[34m[*] 是否抓取服务 Banner？(Y/n)：\033[0m").strip().lower()
    options['banner_grab'] = banner != 'n'

    # 输出格式
    print("\033[34m[*] 选择输出格式：\033[0m")
    print("1、TXT 文本")
    print("2、JSON 格式")
    print("3、CSV 表格")
    print("4、全部格式")
    fmt_choice = input("\033[34m[*] 请选择（默认1）：\033[0m").strip() or "1"
    format_map = {"1": "txt", "2": "json", "3": "csv", "4": "all"}
    options['output_format'] = format_map.get(fmt_choice, "txt")

    return options


def get_thread_count(default: int = 100) -> int:
    """获取并验证线程数"""
    raw = input(f"\033[34m[*] 请输入扫描线程数（默认 {default}）：\033[0m").strip()
    if not raw:
        return default
    if not raw.isdigit():
        print(f"\033[33m[!] 输入无效，使用默认线程数 {default}\033[0m")
        return default
    num = int(raw)
    if num < 1:
        print(f"\033[33m[!] 线程数太小，使用默认线程数 {default}\033[0m")
        return default
    if num > 1000:
        print("\033[33m[!] 线程数过大，限制为 1000\033[0m")
        return 1000
    return num


def scan_single_port(ip: str, port: int, timeout: float = 0.8, verify: bool = False) -> Optional[Tuple[int, str]]:
    """
    扫描单个端口。
    返回 (端口, banner) 元组，否则返回 None。
    使用 connect_ex 避免异常开销，使用 with 语句确保 socket 关闭。
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            # connect_ex 返回 0 表示成功
            if s.connect_ex((ip, port)) == 0:
                # 二次验证（可选）
                if verify and not verify_port(ip, port, timeout * 1.5):
                    return None

                # 尝试抓取 Banner
                banner = ""
                try:
                    s.send(b"HEAD / HTTP/1.0\r\n\r\n")
                    s.send(b"\r\n")
                    banner = s.recv(512).decode('utf-8', errors='ignore').strip()[:200]
                except Exception:
                    pass

                return (port, banner)
    except OSError:
        # 网络层错误（如目标不可达）直接忽略
        pass
    return None


def scan_target(ip: str, ports: list[int], thread_num: int,
               timeout: float, verify: bool, banner_grab: bool) -> List[ScanResult]:
    """扫描单个目标的全部端口"""
    results: List[ScanResult] = []
    completed = 0
    port_num = len(ports)
    print_lock = threading.Lock()
    start_time = time.time()

    print(f"\n\033[34m[*] 正在扫描: {ip} ({port_num} 端口)\033[0m")

    def progress_callback(future):
        nonlocal completed
        with print_lock:
            completed += 1
            update_interval = max(1, min(port_num // 50, 50))
            if completed % update_interval == 0 or completed == port_num:
                percent = completed / port_num * 100
                bar_len = 30
                filled = int(bar_len * completed / port_num)
                bar = "█" * filled + "-" * (bar_len - filled)
                sys.stdout.write(
                    f"\r\033[34m[*] 进度 [{bar}] {percent:.1f}% ({completed}/{port_num})\033[0m"
                )
                sys.stdout.flush()

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=thread_num) as executor:
            future_to_port = {
                executor.submit(scan_single_port, ip, port, timeout, verify): port
                for port in ports
            }

            for future in future_to_port:
                future.add_done_callback(progress_callback)

            for future in concurrent.futures.as_completed(future_to_port):
                port = future_to_port[future]
                try:
                    result = future.result()
                    if result:
                        port_num_ret, banner = result
                        service = get_service_fingerprint(port_num_ret, banner)

                        # 如果开启 Banner 抓取且当前 Banner 为空，尝试深度抓取
                        final_banner = banner
                        if banner_grab and not banner:
                            final_banner = grab_banner(ip, port_num_ret)
                            service = get_service_fingerprint(port_num_ret, final_banner)

                        scan_result = ScanResult(
                            ip=ip,
                            port=port_num_ret,
                            status=PortStatus.OPEN,
                            service=service,
                            banner=final_banner
                        )
                        results.append(scan_result)

                        with print_lock:
                            sys.stdout.write("\r" + " " * 100 + "\r")
                            banner_info = f" [{final_banner[:50]}]" if final_banner else ""
                            print(f"\033[32m[+] {ip}:{port_num_ret} 开放  {service}{banner_info}\033[0m")
                            sys.stdout.flush()
                except Exception:
                    pass

    except KeyboardInterrupt:
        print("\n\033[33m[!] 扫描被用户中断\033[0m")

    # OS 识别（在端口扫描完成后进行）
    if results:
        open_ports = [r.port for r in results]
        banners = [r.banner for r in results if r.banner]
        detected_os, os_ver = detect_os(ip, open_ports, banners)

        # 更新所有结果的 OS 信息
        for r in results:
            r.os = detected_os
            r.os_version = os_ver

        if detected_os != "Unknown":
            ver_info = f" {os_ver}" if os_ver else ""
            print(f"\n\033[36m[*] 检测到操作系统: {detected_os}{ver_info}\033[0m")

    return results


def save_results(results: List[ScanResult], output_format: str) -> None:
    """保存扫描结果到文件（支持多种格式）"""
    if not results:
        return

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    formats = []

    if output_format == 'all':
        formats = ['txt', 'json', 'csv']
    else:
        formats = [output_format]

    for fmt in formats:
        try:
            if fmt == 'txt':
                save_txt(results, timestamp)
            elif fmt == 'json':
                save_json(results, timestamp)
            elif fmt == 'csv':
                save_csv(results, timestamp)
        except Exception as e:
            print(f"\033[31m[!] 保存 {fmt.upper()} 结果失败：{e}\033[0m")


def save_txt(results: List[ScanResult], timestamp: str) -> None:
    """保存 TXT 格式结果（简化版）"""
    filename = f"scan_result_{timestamp}.txt"
    with open(filename, 'w', encoding='utf-8') as f:
        # 标题
        f.write("PORT SCAN REPORT\n")
        f.write("=" * 60 + "\n")
        f.write(f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Hosts: {len({r.ip for r in results})} | Open Ports: {len(results)}\n")
        f.write("=" * 60 + "\n\n")

        # 按 IP 分组
        grouped = {}
        for r in results:
            if r.ip not in grouped:
                grouped[r.ip] = []
            grouped[r.ip].append(r)

        for ip, ip_results in sorted(grouped.items()):
            # OS 信息
            os_info = "Unknown"
            if ip_results and ip_results[0].os != "Unknown":
                os_info = ip_results[0].os

            f.write(f"TARGET: {ip}\n")
            f.write(f"OS: {os_info}\n")
            f.write("-" * 60 + "\n")
            f.write(f"{'PORT':>6}  {'STATE':<6}  {'SERVICE':<16}  {'BANNER/INFO'}\n")
            f.write("-" * 60 + "\n")

            for r in sorted(ip_results, key=lambda x: x.port):
                banner_display = r.banner[:60].replace('\n', ' | ') if r.banner else ""
                f.write(f"{r.port:>5}/tcp  {'OPEN':<6}  {r.service:<16}  {banner_display}\n")

            f.write("\n")

        f.write("=" * 60 + "\n")
        f.write(f"Generated by: Enhanced Port Scanner v2.0\n")

    print(f"\033[34m[*] TXT 结果已保存: {filename}\033[0m")


def save_json(results: List[ScanResult], timestamp: str) -> None:
    """保存 JSON 格式结果"""
    filename = f"scan_result_{timestamp}.json"
    with open(filename, 'w', encoding='utf-8') as f:
        json.dump({
            "scan_time": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            "total_open_ports": len(results),
            "unique_hosts": len({r.ip for r in results}),
            "results": [r.to_dict() for r in results]
        }, f, indent=2, ensure_ascii=False)
    print(f"\033[34m[*] JSON 结果已保存: {filename}\033[0m")


def save_csv(results: List[ScanResult], timestamp: str) -> None:
    """保存 CSV 格式结果"""
    filename = f"scan_result_{timestamp}.csv"
    with open(filename, 'w', encoding='utf-8', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['IP', 'Port', 'Protocol', 'Status', 'Service', 'OS', 'OS Version', 'Banner', 'Timestamp'])
        for r in results:
            writer.writerow([
                r.ip, r.port, 'tcp', r.status.value,
                r.service, r.os, r.os_version, r.banner,
                datetime.fromtimestamp(r.timestamp).strftime('%Y-%m-%d %H:%M:%S')
            ])
    print(f"\033[34m[*] CSV 结果已保存: {filename}\033[0m")


def port_scan(ports: list[int], target_ips: list[str], options: dict) -> None:
    """执行多线程端口扫描（支持多目标）"""
    thread_num = get_thread_count()
    port_num = len(ports)
    total_targets = len(target_ips)

    # 主机存活检测
    alive_targets = []
    if options.get('host_check', True):
        print("\n" + "=" * 50)
        print(f"\033[34m[*] 主机存活检测 ({total_targets} 个目标)\033[0m")
        print("-" * 50)
        for ip in target_ips:
            is_alive = check_host_alive(ip, timeout=2.0)
            status = "\033[32m[+] 存活\033[0m" if is_alive else "\033[31m[-] 不存活\033[0m"
            print(f"{status}  {ip}")
            if is_alive:
                alive_targets.append(ip)
        print(f"\n\033[34m[*] 存活主机: {len(alive_targets)}/{total_targets}\033[0m")

        if not alive_targets:
            print("\033[33m[!] 没有存活的主机，退出扫描\033[0m")
            return
    else:
        alive_targets = target_ips

    print("\n" + "=" * 50)
    print(f"\033[34m[*] 扫描配置\033[0m")
    print(f"[*] 目标数量: {len(alive_targets)}")
    print(f"[*] 端口数量: {port_num}")
    print(f"[*] 线程数量: {thread_num}")
    print(f"[*] 超时设置: 0.8s")
    print(f"[*] 二次验证: {'是' if options.get('verify') else '否'}")
    print(f"[*] Banner 抓取: {'是' if options.get('banner_grab') else '否'}")
    print("=" * 50)

    all_results: List[ScanResult] = []
    overall_start = time.time()

    # 扫描每个目标
    for ip in alive_targets:
        results = scan_target(
            ip=ip,
            ports=ports,
            thread_num=thread_num,
            timeout=0.8,
            verify=options.get('verify', False),
            banner_grab=options.get('banner_grab', False)
        )
        all_results.extend(results)

    overall_elapsed = time.time() - overall_start

    # 输出汇总
    print("\n" + "=" * 60)
    print(f"\033[32m[*] 所有扫描完成！总耗时：{overall_elapsed:.2f} 秒\033[0m")
    print("-" * 60)

    if not all_results:
        print("\033[33m[!] 未发现任何开放端口\033[0m")
    else:
        unique_hosts = len({r.ip for r in all_results})
        print(f"\033[32m[*] 目标主机: {unique_hosts}\033[0m")
        print(f"\033[32m[*] 开放端口: {len(all_results)}\033[0m")
        print("-" * 60)

        # 按 IP 分组显示
        grouped = {}
        for r in all_results:
            if r.ip not in grouped:
                grouped[r.ip] = []
            grouped[r.ip].append(r)

        for ip, ip_results in sorted(grouped.items()):
            os_info = ""
            if ip_results:
                os_name = ip_results[0].os
                os_ver = ip_results[0].os_version
                if os_name and os_name != "Unknown":
                    os_info = f" | OS: \033[36m{os_name}\033[0m"
                    if os_ver:
                        os_info += f" \033[33m({os_ver})\033[0m"

            print(f"\n\033[34m[*] 目标: {ip} ({len(ip_results)} 个开放端口){os_info}\033[0m")
            print("-" * 60)
            for r in sorted(ip_results, key=lambda x: x.port):
                banner_display = f" [{r.banner[:40]}]" if r.banner else ""
                print(f"\033[32m[+] {r.port:>5}/tcp  {r.service}{banner_display}\033[0m")

    print("=" * 60)

    # 保存结果
    if all_results:
        save_results(all_results, options.get('output_format', 'txt'))


def main():
    print_banner()

    # 获取目标（支持多目标/IP段/CIDR）
    print("\n\033[34m[*] 请输入目标（支持 IP/ CIDR/ 范围/ 多目标逗号分隔）：\033[0m")
    print("\033[33m[*] 示例: 192.168.1.1 或 192.168.1.0/24 或 192.168.1.1-100 或 192.168.1.1,192.168.1.2\033[0m")
    try:
        target_input = validate_input("目标地址：")
        target_ips = parse_targets(target_input)

        if len(target_ips) > 100:
            print(f"\n\033[33m[!] 检测到 {len(target_ips)} 个目标，确认继续？(Y/n)：\033[0m", end="")
            if input().strip().lower() == 'n':
                print("\033[31m[!] 用户取消扫描\033[0m")
                sys.exit(1)

        print(f"\033[34m[*] 已加载 {len(target_ips)} 个目标\033[0m")
    except ValueError as e:
        print(f"\n\033[31m[!] {e}\033[0m")
        sys.exit(1)

    # 加载端口字典
    port_list = load_ports()

    # 获取扫描选项
    options = get_scan_options()

    # 执行扫描
    port_scan(port_list, target_ips, options)


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print("\n\033[33m[!] 程序被用户中断\033[0m")
        sys.exit(0)
