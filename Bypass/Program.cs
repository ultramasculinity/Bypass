using System;
using System.Runtime.InteropServices;
using System.Net;
using System.Text;
using System.Linq;
using System.Diagnostics;
using System.Threading.Tasks;
using System.Threading;
using WinDivertWrapper;

class Program
{
    private static IntPtr _handle = IntPtr.Zero;
    private static bool _running = true;

    static void Main(string[] args)
    {
        Console.WriteLine("--- SENIOR STEALTH SLICER v3.0 (DNS-AWARE) ---");
        Console.CancelKeyPress += (s, e) => { e.Cancel = true; _running = false; };

        // 1. INVESTIGATION & NEUTRALIZATION: Who is holding Port 53 (DNS)?
        if (false)
        {
            string dnsHolder = FindProcessOnPort(53);
            if (!string.IsNullOrEmpty(dnsHolder))
            {
                Console.WriteLine($"[!] DNS HIJACKER DETECTED: {dnsHolder} on Port 53.");

                // Continuous Kill Loop in background
                _ = Task.Run(async () =>
                {
                    while (_running)
                    {
                        try
                        {
                            var targets = Process.GetProcessesByName(dnsHolder);
                            foreach (var p in targets)
                            {
                                p.Kill();
                                Console.WriteLine($"[!] {dnsHolder} (PID: {p.Id}) terminated.");
                            }
                        }
                        catch { /* Access Denied or already dead */ }
                        await Task.Delay(200);
                    }
                });
            }
        }

        // 2. PRE-FLIGHT: Flush DNS to clear corporate poisoning
        FlushDns();

        // 3. START INTERCEPTOR
        string filter = "outbound and tcp.DstPort == 443";
        _handle = WinDivertNative.WinDivertOpen(filter, WinDivertLayer.Network, 0, WinDivertFlags.None);

        if (_handle == IntPtr.Zero || (long)_handle == -1)
        {
            Console.WriteLine("[-] WinDivert failed. Check Admin rights.");
            return;
        }

        uint bufferSize = 65535;
        IntPtr packetBuffer = Marshal.AllocHGlobal((int)bufferSize);
        WinDivertAddress addr = new WinDivertAddress();

        Console.WriteLine("[+] Interceptor Active. Splitting handshakes...");

        try
        {
            while (_running)
            {
                if (WinDivertNative.WinDivertRecv(_handle, packetBuffer, bufferSize, out var recvLen, ref addr))
                {
                    if (IsTlsClientHello(packetBuffer, recvLen))
                    {
                        string sni = ExtractSNI(packetBuffer, recvLen);
                        Console.WriteLine($"\n[TARGET] SNI: {sni ?? "Unknown Domain"}");
                        SplitAndSend(packetBuffer, recvLen, addr);
                    }
                    else
                    {
                        WinDivertNative.WinDivertSend(_handle, packetBuffer, recvLen, out _, ref addr);
                    }
                }
            }
        }
        finally
        {
            Marshal.FreeHGlobal(packetBuffer);
            WinDivertNative.WinDivertClose(_handle);
        }
    }

    private static void FlushDns()
    {
        try
        {
            Process.Start(new ProcessStartInfo("ipconfig", "/flushdns") { CreateNoWindow = true }).WaitForExit();
            Console.WriteLine("[+] DNS Cache Flushed.");
        }
        catch { }
    }

    private static string FindProcessOnPort(int port)
    {
        try
        {
            var psi = new ProcessStartInfo("netstat", "-ano") { RedirectStandardOutput = true, UseShellExecute = false, CreateNoWindow = true };
            using var p = Process.Start(psi);
            string output = p.StandardOutput.ReadToEnd();
            var line = output.Split('\n').FirstOrDefault(l => l.Contains($":{port}") && l.Contains("LISTENING"));
            if (line != null)
            {
                var parts = line.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                int pid = int.Parse(parts.Last());
                return Process.GetProcessById(pid).ProcessName;
            }
        }
        catch { }
        return null;
    }

    private static unsafe bool IsTlsClientHello(IntPtr ptr, uint len)
    {
        byte* buf = (byte*)ptr.ToPointer();
        int ipLen = (buf[0] & 0x0F) * 4;
        byte* tcp = buf + ipLen;
        int tcpLen = ((tcp[12] >> 4) & 0x0F) * 4;
        int payOffset = ipLen + tcpLen;
        return (len > payOffset + 5 && buf[payOffset] == 0x16 && buf[payOffset + 1] == 0x03 && buf[payOffset + 5] == 0x01);
    }

    private static unsafe string ExtractSNI(IntPtr ptr, uint len)
    {
        byte* buf = (byte*)ptr.ToPointer();
        int ipLen = (buf[0] & 0x0F) * 4;
        byte* tcp = buf + ipLen;
        int tcpLen = ((tcp[12] >> 4) & 0x0F) * 4;
        byte* payload = tcp + tcpLen;
        int payLen = (int)len - (ipLen + tcpLen);

        try
        {
            int pos = 5 + 4 + 2 + 32; // TLS Header + Handshake + Version + Random
            if (pos >= payLen) return null;
            int sessionIdLen = payload[pos++];
            pos += sessionIdLen;
            if (pos + 2 >= payLen) return null;
            int cipherLen = (payload[pos] << 8) | payload[pos + 1];
            pos += 2 + cipherLen;
            if (pos >= payLen) return null;
            int compLen = payload[pos++];
            pos += compLen;
            if (pos + 2 >= payLen) return null;
            int extensionsLen = (payload[pos] << 8) | payload[pos + 1];
            pos += 2;

            int extensionsEnd = pos + extensionsLen;
            while (pos + 4 <= extensionsEnd && pos + 4 <= payLen)
            {
                int extType = (payload[pos] << 8) | payload[pos + 1];
                int extLen = (payload[pos + 2] << 8) | payload[pos + 3];
                pos += 4;
                if (extType == 0x00)
                { // SNI
                    int nameListLen = (payload[pos] << 8) | payload[pos + 1];
                    int nameLen = (payload[pos + 3] << 8) | payload[pos + 4];
                    return Encoding.ASCII.GetString(payload + pos + 5, nameLen);
                }
                pos += extLen;
            }
        }
        catch { }
        return null;
    }

    private static unsafe void SplitAndSend(IntPtr ptr, uint len, WinDivertAddress addr)
    {
        byte* buf = (byte*)ptr.ToPointer();
        int ipLen = (buf[0] & 0x0F) * 4;
        byte* tcp = buf + ipLen;
        int tcpLen = ((tcp[12] >> 4) & 0x0F) * 4;
        int headerTotal = ipLen + tcpLen;
        int payloadLen = (int)len - headerTotal;

        int splitAt = 2;

        // Fragment 1
        UpdateIpAndTcpLength(buf, ipLen, tcpLen, splitAt);
        WinDivertNative.WinDivertHelperCalcChecksums(ptr, (uint)(headerTotal + splitAt), ref addr, 0);
        WinDivertNative.WinDivertSend(_handle, ptr, (uint)(headerTotal + splitAt), out _, ref addr);

        // Fragment 2
        byte[] remainder = new byte[payloadLen - splitAt];
        Marshal.Copy(new IntPtr(buf + headerTotal + splitAt), remainder, 0, remainder.Length);
        Marshal.Copy(remainder, 0, new IntPtr(buf + headerTotal), remainder.Length);

        uint* seqPtr = (uint*)(tcp + 4);
        uint currentSeq = (uint)IPAddress.NetworkToHostOrder((int)*seqPtr);
        *seqPtr = (uint)IPAddress.HostToNetworkOrder((int)(currentSeq + (uint)splitAt));

        UpdateIpAndTcpLength(buf, ipLen, tcpLen, payloadLen - splitAt);
        WinDivertNative.WinDivertHelperCalcChecksums(ptr, (uint)(headerTotal + (payloadLen - splitAt)), ref addr, 0);
        WinDivertNative.WinDivertSend(_handle, ptr, (uint)(headerTotal + (payloadLen - splitAt)), out _, ref addr);

        Console.WriteLine($"[SPLIT] {len} bytes -> {headerTotal + splitAt} + {headerTotal + (payloadLen - splitAt)}");
    }

    private static unsafe void UpdateIpAndTcpLength(byte* buf, int ipLen, int tcpLen, int newPayloadLen)
    {
        ushort totalIpLen = (ushort)(ipLen + tcpLen + newPayloadLen);
        buf[2] = (byte)(totalIpLen >> 8);
        buf[3] = (byte)(totalIpLen & 0xFF);
    }
}