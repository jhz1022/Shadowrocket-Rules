"""Read-only Parallels guest measurements. Never start a VM or change its network."""
import json
import re
import subprocess


def powershell(body, timeout=25):
    program = ("& {\n$ErrorActionPreference='Stop'\n$ProgressPreference='SilentlyContinue'\n"
               + body.strip() + "\n}\n\n")
    run = subprocess.run(['prlctl', 'exec', 'Windows 11', '--current-user', 'powershell.exe',
                          '-NoProfile', '-NonInteractive', '-Command', '-'],
                         input=program.encode('ascii'), capture_output=True, timeout=timeout)
    if run.returncode or run.stderr.strip():
        raise OSError('Guest probe unavailable')
    return json.loads(run.stdout)


def resolve(host):
    if not re.fullmatch('[a-z0-9.-]+', host) or host.startswith('-'):
        raise ValueError('Invalid public host')
    info = subprocess.run(['prlctl', 'list', '-i', 'Windows 11'], capture_output=True, timeout=8)
    adapters = re.findall(rb'^\s*net\d+ \(\+\) type=(\w+)', info.stdout, re.M)
    if info.returncode or adapters != [b'bridged']:
        raise OSError('A single bridged guest adapter is required')
    return powershell("$name='" + host + "'\n" + r"""
$settings=Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$routes=@(Get-NetRoute -AddressFamily IPv4 | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/0','0.0.0.0/1','128.0.0.0/1') })
$adapters=@(Get-NetAdapter | Where-Object Status -eq 'Up')
if ($settings.ProxyEnable -or $settings.AutoConfigURL -or $routes.Count -ne 1 -or
    $routes[0].DestinationPrefix -ne '0.0.0.0/0' -or $adapters.Count -ne 1 -or
    $routes[0].InterfaceIndex -ne $adapters[0].ifIndex -or $adapters[0].InterfaceDescription -notmatch 'Parallels|VirtIO') {
    throw 'Check guest network'
}
$os=Get-CimInstance Win32_OperatingSystem
$cpu=(Get-CimInstance Win32_Processor | Measure-Object LoadPercentage -Average).Average
if ($os.FreePhysicalMemory -lt 1048576 -or $cpu -gt 70) { throw 'Guest busy' }
$answers=@(Resolve-DnsName -Name $name -Type A -DnsOnly -NoHostsFile | Where-Object Type -eq 'A' | Select-Object -ExpandProperty IPAddress)
[PSCustomObject]@{adapter=$adapters[0].ifIndex;addresses=$answers} | ConvertTo-Json -Compress
""")


def measure(host, address, adapter):
    import ipaddress
    ip = ipaddress.IPv4Address(address)
    if not ip.is_global or ip.is_multicast or not re.fullmatch('[a-z0-9.-]+', host) or host.startswith('-'):
        raise ValueError('Invalid probe target')
    params = f"$name='{host}'\n$ip='{ip}'\n$adapter={int(adapter)}\n"
    return powershell(params + r"""
$route=Find-NetRoute -RemoteIPAddress $ip | Where-Object DestinationPrefix
if ($route.InterfaceIndex -ne $adapter) { throw 'Guest route changed' }
$http=& curl.exe -q --noproxy '*' --resolve "${name}:443:${ip}" --head --silent --output NUL --max-time 8 --write-out '%{http_code}' "https://$name/"
$verified=$LASTEXITCODE -eq 0
$ping=New-Object System.Net.NetworkInformation.Ping
$rtt=@()
try {
    foreach ($i in 1..2) {
        $answer=$ping.Send($ip,1500)
        if ($answer.Status -eq 'Success') { $rtt+=$answer.RoundtripTime }
    }
} finally { $ping.Dispose() }
$trace=@(& tracert.exe -d -h 18 -w 350 $ip)
$hops=@($trace | Where-Object {$_ -match '^\s*\d+\s+.*\d+\.\d+\.\d+\.\d+\s*$'})
[PSCustomObject]@{
    route='bridged-win11'
    address=$ip
    https=@{status=[int]$http;verified=$verified}
    ping=@{rtt_ms=$rtt}
    traceroute=@{hops_seen=$hops.Count;target_replied=[bool]($hops -match ([Regex]::Escape($ip)+'\s*$'))}
} | ConvertTo-Json -Depth 3 -Compress
""", timeout=60)
