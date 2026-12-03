using System.Diagnostics;
using System.Security.Principal;
using System.Text;

namespace Bypass.MachineStackConfiguration
{
    internal class NetworkConfigurationUtils
    {
        public void EnsureDoh()
        {
            Assertion.True(OperatingSystem.IsWindows(), "Windows only.");

            using (var identity = WindowsIdentity.GetCurrent())
            {
                var principal = new WindowsPrincipal(identity);

                Assertion.True(principal.IsInRole(WindowsBuiltInRole.Administrator), "Administrator privileges required.");
            }
            const string script = @"
$ErrorActionPreference = 'Stop'

$dohServers = @(
    @{
        Address  = '1.1.1.1'
        Template = 'https://cloudflare-dns.com/dns-query'
    },
    @{
        Address  = '1.0.0.1'
        Template = 'https://cloudflare-dns.com/dns-query'
    }
)

foreach ($server in $dohServers) {
    $parameters = @{
        ServerAddress      = $server.Address
        DohTemplate        = $server.Template
        AutoUpgrade        = $true
        AllowFallbackToUdp = $false
    }

    $existing = Get-DnsClientDohServerAddress |
        Where-Object { $_.ServerAddress -eq $server.Address }

    if ($null -eq $existing) {
        Add-DnsClientDohServerAddress @parameters
    }
    else {
        Set-DnsClientDohServerAddress @parameters
    }
}

$route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' |
    Sort-Object RouteMetric |
    Select-Object -First 1

if ($null -eq $route) {
    throw 'No IPv4 default route was found.'
}

$interfaceIndex = $route.InterfaceIndex
$adapter = Get-NetAdapter -InterfaceIndex $interfaceIndex

Write-Output ('Configuring adapter: ' + $adapter.Name)

# Return DNS to automatic before applying the new IPv4 settings.
Set-DnsClientServerAddress `
    -InterfaceIndex $interfaceIndex `
    -ResetServerAddresses

Set-DnsClientServerAddress `
    -InterfaceIndex $interfaceIndex `
    -ServerAddresses @('1.1.1.1', '1.0.0.1')

Clear-DnsClientCache

Write-Output 'DoH configured and DNS cache cleared.'
Get-DnsClientServerAddress -InterfaceIndex $interfaceIndex
";

            RunPowerShellAsync(script);
        }

        private static void RunPowerShellAsync(string script)
        {
            var encoded = Convert.ToBase64String(
                Encoding.Unicode.GetBytes(script));

            var startInfo = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };

            startInfo.ArgumentList.Add("-NoProfile");
            startInfo.ArgumentList.Add("-NonInteractive");
            startInfo.ArgumentList.Add("-EncodedCommand");
            startInfo.ArgumentList.Add(encoded);

            using var process = new Process { StartInfo = startInfo };
            Assertion.True(process.Start(), "Could not start PowerShell.");
            process.StandardOutput.ReadToEnd().Info();
            string error = process.StandardError.ReadToEnd();
            process.WaitForExit();
            Assertion.True(process.ExitCode == 0, error);
            $"PowerShell exited with code {process.ExitCode}".Info();
        }


    }
}
