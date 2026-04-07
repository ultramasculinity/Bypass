using System;
using System.Runtime.InteropServices;
using System.Net;
using System.Text;
using System.Linq;
using System.Runtime.CompilerServices;
using WinDivertWrapper; // Ensure your native wrapper matches
using Bypass.Layouts;

unsafe class Program
{
    private static IntPtr _handle = IntPtr.Zero;
    private static bool _running = true;

    static void Main(string[] args)
    {
        Console.Title = "SENIOR STEALTH SLICER v4.2";
        Console.WriteLine("--- STEALTH SLICER v4.2 (OOP REFACTORED) ---");

        string filter = "outbound and tcp.DstPort == 443 and tcp.PayloadLength > 0";
        _handle = WinDivertNative.WinDivertOpen(filter, WinDivertLayer.Network, 0, WinDivertFlags.None);

        if (_handle == IntPtr.Zero || (long)_handle == -1)
        {
            Console.WriteLine("[-] CRITICAL: Admin rights required.");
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
                    // 1. Create the high-level Packet Wrapper
                    Span<byte> rawSpan = new(packetBuffer.ToPointer(), (int)recvLen);
                    IPV4Packet ipPacket = new(rawSpan);

                    // 2. Structural Validation
                    if (ipPacket.Header.Version != 4)
                    {
                        Forward(packetBuffer, recvLen, ref addr);
                        continue;
                    }

                    // 3. Map the TCP Segment
                    TcpSegment tcpSeg = new(ipPacket.GetPayload());
                    Span<byte> tlsData = tcpSeg.GetPayload();

                    if (IsTlsClientHello(tlsData))
                    {
                        AuditLog(ipPacket, tcpSeg, tlsData);
                        SplitAndSend(packetBuffer, recvLen, addr, ipPacket, tcpSeg);
                    }
                    else
                    {
                        Forward(packetBuffer, recvLen, ref addr);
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

    // --- CLEAN HELPER METHODS ---

    private static void Forward(IntPtr ptr, uint len, ref WinDivertAddress addr) =>
        WinDivertNative.WinDivertSend(_handle, ptr, len, out _, ref addr);

    private static bool IsTlsClientHello(Span<byte> tls)
    {
        // 1. Absolute minimum to see the Handshake Type
        if (tls.Length < 6) return false;

        // 2. The Essentials
        // tls[0] == 0x16 (Handshake Record)
        // tls[1] == 0x03 (Major Version 3 - used by SSL 3.0 through TLS 1.3)
        // tls[5] == 0x01 (Handshake Type: Client Hello)

        bool isHandshakeRecord = tls[0] == 0x16;
        bool isVersion3 = tls[1] == 0x03;
        bool isClientHello = tls[5] == 0x01;

        // We only care if it LOOKS like a ClientHello start. 
        // Don't over-validate lengths yet, because WinDivert might give us 
        // a partial segment if the MTU is tight.
        return isHandshakeRecord && isVersion3 && isClientHello;
    }

    private static unsafe void SplitAndSend(IntPtr ptr, uint len, WinDivertAddress addr, IPV4Packet ip, TcpSegment tcp)
    {
        byte* buf = (byte*)ptr.ToPointer();
        int headersLen = ip.Header.HeaderLength + tcp.Header.HeaderLength;
        Span<byte> payload = tcp.GetPayload();

        // 1. Find SNI and Calculate Split Point
        var (sniOffset, sniLength) = GetSniLocation(payload);

        // Default to splitting after the 1st byte of the TLS record (the 0x16)
        int splitAt = 1;

        if (sniOffset != -1 && sniLength > 3)
        {
            // Surgical Split: Middle of the domain
            splitAt = sniOffset + (sniLength / 2);
        }

        // Guard: Ensure 0 < splitAt < payload.Length
        splitAt = Math.Clamp(splitAt, 1, payload.Length - 1);

        // --- RESTORED VISUAL LOGGING ---
        LogSplitVisuals(payload, splitAt);

        // --- FRAGMENT 1 ---
        ushort frag1Total = (ushort)(headersLen + splitAt);
        ip.Header.SetTotalLength(frag1Total);

        WinDivertNative.WinDivertHelperCalcChecksums(ptr, frag1Total, ref addr, 0);
        WinDivertNative.WinDivertSend(_handle, ptr, frag1Total, out _, ref addr);

        // --- FRAGMENT 2 ---
        int remainingLen = payload.Length - splitAt;

        // Shift remaining payload to the 'start' of the payload area (Zero-Copy move)
        Buffer.MemoryCopy(buf + headersLen + splitAt, buf + headersLen, remainingLen, remainingLen);

        // Update TCP Sequence Number for the second packet
        // Sequence Number = Original Seq + bytes sent in Frag 1
        tcp.Header.SequenceNumber = (uint)IPAddress.HostToNetworkOrder((int)(tcp.Header.Seq + (uint)splitAt));

        ushort frag2Total = (ushort)(headersLen + remainingLen);
        ip.Header.SetTotalLength(frag2Total);

        WinDivertNative.WinDivertHelperCalcChecksums(ptr, frag2Total, ref addr, 0);
        WinDivertNative.WinDivertSend(_handle, ptr, frag2Total, out _, ref addr);
    }

    private static void LogSplitVisuals(Span<byte> payload, int splitAt)
    {
        // Take 10 bytes before and 10 bytes after the split for the console
        var head = payload.Slice(Math.Max(0, splitAt - 10), Math.Min(10, splitAt));
        var tail = payload.Slice(splitAt, Math.Min(10, payload.Length - splitAt));

        string headStr = Encoding.ASCII.GetString(head.ToArray()).Replace("\0", ".");
        string tailStr = Encoding.ASCII.GetString(tail.ToArray()).Replace("\0", ".");

        Console.ForegroundColor = ConsoleColor.Yellow;
        Console.WriteLine($"[SPLIT] Point: {splitAt} | Fragment Map: [...{headStr}] <|SPLIT|> [{tailStr}...]");
        Console.ResetColor();
    }
    private static void AuditLog(IPV4Packet ip, TcpSegment tcp, Span<byte> tls)
    {
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine($"\n[{DateTime.Now:HH:mm:ss.fff}] {ip.Header.SourceIpString} -> {ip.Header.DestIpString}");
        Console.WriteLine($"[TCP] Seq: {tcp.Header.Seq} | Payload: {tls.Length} bytes");
        Console.ResetColor();
    }


    private static (int offset, int length) GetSniLocation(Span<byte> tls)
    {
        try
        {
            int pos = 5 + 4 + 2 + 32; // Standard TLS skip
            if (pos >= tls.Length) return (-1, 0);

            pos += tls[pos] + 1; // Session ID
            int cipherLen = (tls[pos] << 8) | tls[pos + 1];
            pos += 2 + cipherLen + tls[pos + 2 + cipherLen] + 1; // Ciphers + Compression

            int extLen = (tls[pos] << 8) | tls[pos + 1];
            pos += 2;
            int end = pos + extLen;

            while (pos + 4 <= end)
            {
                int type = (tls[pos] << 8) | tls[pos + 1];
                int len = (tls[pos + 2] << 8) | tls[pos + 3];
                if (type == 0x00)
                { // SNI
                    int nameLen = (tls[pos + 7] << 8) | tls[pos + 8];
                    return (pos + 9, nameLen);
                }
                pos += 4 + len;
            }
        }
        catch { }
        return (-1, 0);
    }
}