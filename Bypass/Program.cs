using System;
using System.Runtime.InteropServices;
using System.Net;
using System.Text;
using System.Linq;
using System.Diagnostics;
using WinDivertWrapper;

class Program
{
    private static IntPtr _handle = IntPtr.Zero;
    private static bool _running = true;

    static void Main(string[] args)
    {
        Console.Title = "SENIOR STEALTH SLICER v4.1";
        Console.WriteLine("--- STEALTH SLICER v4.1 (LIVE CONSOLE AUDIT) ---");
        Console.WriteLine("[INFO] Monitoring Outbound Port 443...");
        Console.CancelKeyPress += (s, e) => { e.Cancel = true; _running = false; };

        // Filter: Only outbound TCP traffic to port 443 that contains a payload
        string filter = "outbound and tcp.DstPort == 443 and tcp.PayloadLength > 0";
        _handle = WinDivertNative.WinDivertOpen(filter, WinDivertLayer.Network, 0, WinDivertFlags.None);

        if (_handle == IntPtr.Zero || (long)_handle == -1)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine("[-] CRITICAL: Failed to open WinDivert. Run as ADMIN.");
            Console.ResetColor();
            return;
        }

        uint bufferSize = 65535;
        IntPtr packetBuffer = Marshal.AllocHGlobal((int)bufferSize);
        WinDivertAddress addr = new WinDivertAddress();

        try
        {
            while (_running)
            {
                if (WinDivertNative.WinDivertRecv(_handle, packetBuffer, bufferSize, out var recvLen, ref addr))
                {
                    if (IsTlsClientHello(packetBuffer, recvLen))
                    {
                        string sni = ExtractSNI(packetBuffer, recvLen) ?? "UNKNOWN_SNI";
                        string destIp = GetDestIp(packetBuffer);

                        // Detailed Console Logging
                        Console.ForegroundColor = ConsoleColor.Cyan;
                        Console.WriteLine("\n" + new string('=', 60));
                        Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] TLS HANDSHAKE DETECTED");
                        Console.ForegroundColor = ConsoleColor.White;
                        Console.WriteLine($" TARGET SNI : {sni}");
                        Console.WriteLine($" DESTINATION: {destIp}:443");
                        Console.WriteLine($" PACKET LEN : {recvLen} bytes");

                        SplitAndSend(packetBuffer, recvLen, addr);

                        Console.ForegroundColor = ConsoleColor.Green;
                        Console.WriteLine("[+] STEALTH SPLIT EXECUTED");
                        Console.ForegroundColor = ConsoleColor.Cyan;
                        Console.WriteLine(new string('=', 60));
                        Console.ResetColor();
                    }
                    else
                    {
                        // Forward non-ClientHello packets untouched
                        WinDivertNative.WinDivertSend(_handle, packetBuffer, recvLen, out _, ref addr);
                    }
                }
            }
        }
        finally
        {
            Marshal.FreeHGlobal(packetBuffer);
            WinDivertNative.WinDivertClose(_handle);
            Console.WriteLine("\n[!] Slicer stopped. System handles released.");
        }
    }

    private static unsafe string GetDestIp(IntPtr ptr)
    {
        byte* buf = (byte*)ptr.ToPointer();
        // IPv4 Destination Address starts at offset 16
        return $"{buf[16]}.{buf[17]}.{buf[18]}.{buf[19]}";
    }

    private static unsafe bool IsTlsClientHello(IntPtr ptr, uint len)
    {
        byte* buf = (byte*)ptr.ToPointer();
        int ipHeaderLen = (buf[0] & 0x0F) * 4;
        byte* tcp = buf + ipHeaderLen;
        int tcpHeaderLen = ((tcp[12] >> 4) & 0x0F) * 4;
        int payloadOffset = ipHeaderLen + tcpHeaderLen;

        // Verify: TLS Handshake (0x16), Version (0x03), Type: ClientHello (0x01)
        return (len > payloadOffset + 5 &&
                buf[payloadOffset] == 0x16 &&
                buf[payloadOffset + 1] == 0x03 &&
                buf[payloadOffset + 5] == 0x01);
    }

    private static unsafe string ExtractSNI(IntPtr ptr, uint len)
    {
        byte* buf = (byte*)ptr.ToPointer();
        int ipHeaderLen = (buf[0] & 0x0F) * 4;
        byte* tcp = buf + ipHeaderLen;
        int tcpHeaderLen = ((tcp[12] >> 4) & 0x0F) * 4;
        byte* payload = tcp + tcpHeaderLen;
        int payLen = (int)len - (ipHeaderLen + tcpHeaderLen);

        try
        {
            int pos = 5 + 4 + 2 + 32; // Skip Record Header(5), Handshake(4), Version(2), Random(32)
            if (pos >= payLen) return null;
            pos += payload[pos] + 1; // Skip Session ID
            int cipherLen = (payload[pos] << 8) | payload[pos + 1];
            pos += 2 + cipherLen; // Skip Ciphers
            pos += payload[pos] + 1; // Skip Compression
            int extLen = (payload[pos] << 8) | payload[pos + 1];
            pos += 2; // Jump to Extensions

            int end = pos + extLen;
            while (pos + 4 <= end)
            {
                int type = (payload[pos] << 8) | payload[pos + 1];
                int length = (payload[pos + 2] << 8) | payload[pos + 3];
                pos += 4;
                if (type == 0x00)
                { // Server Name Indication
                    int nameListLen = (payload[pos] << 8) | payload[pos + 1];
                    int nameLen = (payload[pos + 3] << 8) | payload[pos + 4];
                    return Encoding.ASCII.GetString(payload + pos + 5, nameLen);
                }
                pos += length;
            }
        }
        catch { }
        return null;
    }

    private static unsafe void SplitAndSend(IntPtr ptr, uint len, WinDivertAddress addr)
    {
        byte* buf = (byte*)ptr.ToPointer();

        // 1. Calculate Headers with Bounds Checking
        int ipLen = (buf[0] & 0x0F) * 4;
        if (len < ipLen + 20) return; // Minimum TCP header size check

        byte* tcp = buf + ipLen;
        int tcpLen = ((tcp[12] >> 4) & 0x0F) * 4;
        int headerTotal = ipLen + tcpLen;

        // 2. Determine Payload Reality
        int payloadLen = (int)len - headerTotal;
        if (payloadLen <= 1)
        {
            // If there's no payload to split, just send it and get out
            WinDivertNative.WinDivertSend(_handle, ptr, len, out _, ref addr);
            return;
        }

        byte* payload = buf + headerTotal;

        // 3. Find SNI and Calculate Split Point
        var (sniOffset, sniLength) = GetSniLocation(payload, payloadLen);

        int splitAt;
        if (sniOffset != -1 && sniLength > 3)
        {
            // Surgical Split: Middle of the domain
            splitAt = sniOffset + (sniLength / 2);
        }
        else
        {
            // Fallback: Split after the first byte of the TLS record (0x16)
            splitAt = 1;
        }

        // --- CRITICAL SAFETY GUARD ---
        // Ensure 0 < splitAt < payloadLen to prevent Overflow/Index exceptions
        splitAt = Math.Max(1, Math.Min(splitAt, payloadLen - 1));

        // 4. Detailed Logging (Safe extraction)
        LogSafeSplit(payload, payloadLen, splitAt);

        // --- FRAGMENT 1 ---
        UpdateIpLength(buf, (ushort)(headerTotal + splitAt));
        WinDivertNative.WinDivertHelperCalcChecksums(ptr, (uint)(headerTotal + splitAt), ref addr, 0);
        WinDivertNative.WinDivertSend(_handle, ptr, (uint)(headerTotal + splitAt), out _, ref addr);

        // --- FRAGMENT 2 ---
        int remainingLen = payloadLen - splitAt;
        byte[] remainder = new byte[remainingLen]; // Now guaranteed to be >= 0
        Marshal.Copy(new IntPtr(buf + headerTotal + splitAt), remainder, 0, remainingLen);

        // Re-use the original buffer for the second packet
        Marshal.Copy(remainder, 0, new IntPtr(buf + headerTotal), remainingLen);

        // Update TCP Sequence Number for the second fragment
        uint* seqPtr = (uint*)(tcp + 4);
        uint currentSeq = (uint)IPAddress.NetworkToHostOrder((int)*seqPtr);
        *seqPtr = (uint)IPAddress.HostToNetworkOrder((int)(currentSeq + (uint)splitAt));

        UpdateIpLength(buf, (ushort)(headerTotal + remainingLen));
        WinDivertNative.WinDivertHelperCalcChecksums(ptr, (uint)(headerTotal + remainingLen), ref addr, 0);
        WinDivertNative.WinDivertSend(_handle, ptr, (uint)(headerTotal + remainingLen), out _, ref addr);
    }

    private static unsafe void LogSafeSplit(byte* payload, int totalLen, int splitAt)
    {
        // Extract head and tail for visual confirmation
        byte[] head = new byte[splitAt];
        Marshal.Copy((IntPtr)payload, head, 0, splitAt);

        int tailSize = Math.Min(totalLen - splitAt, 32);
        byte[] tail = new byte[tailSize];
        Marshal.Copy((IntPtr)(payload + splitAt), tail, 0, tailSize);

        string headStr = new(head.Select(b => (b >= 32 && b <= 126) ? (char)b : '.').ToArray());
        string tailStr = new(tail.Select(b => (b >= 32 && b <= 126) ? (char)b : '.').ToArray());

        Console.ForegroundColor = ConsoleColor.Yellow;
        Console.WriteLine($"[SPLIT] Payload:{totalLen}b | Slicing at:{splitAt}");
        Console.WriteLine($"  Head (end): ...{headStr.Substring(Math.Max(0, headStr.Length - 10))}");
        Console.WriteLine($"  Tail (start): {tailStr}...");
        Console.ResetColor();
    }

    private static unsafe (int offset, int length) GetSniLocation(byte* payload, int payLen)
    {
        try
        {
            int pos = 5 + 4 + 2 + 32; // Skip TLS Headers
            if (pos >= payLen) return (-1, 0);
            pos += payload[pos] + 1; // Session ID
            int cipherLen = (payload[pos] << 8) | payload[pos + 1];
            pos += 2 + cipherLen; // Ciphers
            pos += payload[pos] + 1; // Compression
            int extLen = (payload[pos] << 8) | payload[pos + 1];
            pos += 2;

            int end = pos + extLen;
            while (pos + 4 <= end)
            {
                int type = (payload[pos] << 8) | payload[pos + 1];
                int length = (payload[pos + 2] << 8) | payload[pos + 3];
                pos += 4;
                if (type == 0x00) // SNI
                {
                    // pos + 0..1: list len, pos + 2: type (0), pos + 3..4: name len
                    int nameLen = (payload[pos + 3] << 8) | payload[pos + 4];
                    return (pos + 5, nameLen);
                }
                pos += length;
            }
        }
        catch { }
        return (-1, 0);
    }

    private static string ExtractPrintable(byte[] data)
    {
        // Only grab the last bit of the head or first bit of the tail to show the split
        var chars = data.Select(b => (b >= 32 && b <= 126) ? (char)b : ' ').ToArray();
        return new string(chars).Trim();
    }

    private static unsafe void UpdateIpLength(byte* buf, ushort totalLen)
    {
        buf[2] = (byte)(totalLen >> 8);
        buf[3] = (byte)(totalLen & 0xFF);
    }
}