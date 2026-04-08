using System;
using System.Runtime.InteropServices;
using System.Net;
using System.Text;
using System.Net.Security;
using WinDivertWrapper;
using Bypass.Layouts;

unsafe class Program
{
    private static IntPtr _handle = IntPtr.Zero;
    private static bool _running = true;

    static void Main(string[] args)
    {
        Console.Title = "SENIOR STEALTH SLICER v4.2 - .NET INTEGRATED";
        Console.WriteLine("--- STEALTH SLICER v4.2 (MAXIMIZING .NET INTERNALS) ---");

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
                    Span<byte> rawSpan = new(packetBuffer.ToPointer(), (int)recvLen);
                    IPV4Packet ipPacket = new(rawSpan);

                    if (ipPacket.Header.Version != 4)
                    {
                        Forward(packetBuffer, recvLen, ref addr);
                        continue;
                    }

                    TcpSegment tcpSeg = new(ipPacket.GetPayload());
                    Span<byte> tlsData = tcpSeg.GetPayload();

                    // --- UTILIZING .NET LOGIC: STEP 1 (The Header) ---
                    TlsFrameHeader frameHeader = default;
                    if (TlsFrameHelper.TryGetFrameHeader(tlsData, ref frameHeader))
                    {
                        // --- UTILIZING .NET LOGIC: STEP 2 (The Handshake Type) ---
                        // We only proceed if the .NET logic confirms this is a Handshake
                        if (frameHeader.Type == TlsContentType.Handshake)
                        {
                            AuditLog(ipPacket, tcpSeg, tlsData);
                            SplitAndSend(packetBuffer, recvLen, addr, ipPacket, tcpSeg);
                            continue;
                        }
                    }

                    Forward(packetBuffer, recvLen, ref addr);
                }
            }
        }
        finally
        {
            Marshal.FreeHGlobal(packetBuffer);
            WinDivertNative.WinDivertClose(_handle);
        }
    }

    private static void Forward(IntPtr ptr, uint len, ref WinDivertAddress addr) =>
        WinDivertNative.WinDivertSend(_handle, ptr, len, out _, ref addr);

    private static unsafe void SplitAndSend(IntPtr ptr, uint len, WinDivertAddress addr, IPV4Packet ip, TcpSegment tcp)
    {
        byte* buf = (byte*)ptr.ToPointer();

        // 1. Capture original dimensions before any mutation
        int ipHeaderLen = ip.Header.HeaderLength;
        int tcpHeaderLen = tcp.Header.HeaderLength;
        int headersLen = ipHeaderLen + tcpHeaderLen;

        Span<byte> payload = tcp.GetPayload();
        int originalPayloadLen = payload.Length;
        uint originalSeq = (uint)IPAddress.NetworkToHostOrder((int)tcp.Header.SequenceNumber);

        // 2. Determine Split Point using .NET Logic
        int splitAt = 1;
        TlsFrameHelper.TlsFrameInfo info = default;
        if (TlsFrameHelper.TryGetFrameInfo(payload, ref info, TlsFrameHelper.ProcessingOptions.ServerName)
            && !string.IsNullOrEmpty(info.TargetName))
        {
            int sniIdx = payload.IndexOf(Encoding.UTF8.GetBytes(info.TargetName));
            if (sniIdx != -1) splitAt = sniIdx + (info.TargetName.Length / 2);
        }
        splitAt = Math.Clamp(splitAt, 1, originalPayloadLen - 1);

        // --- FRAGMENT 1 ---
        ushort frag1Total = (ushort)(headersLen + splitAt);
        ip.Header.SetTotalLength(frag1Total);

        WinDivertNative.WinDivertHelperCalcChecksums(ptr, frag1Total, ref addr, 0);
        WinDivertNative.WinDivertSend(_handle, ptr, frag1Total, out _, ref addr);

        // --- FRAGMENT 2 ---
        int remainingLen = originalPayloadLen - splitAt;
        int frag2TotalSize = headersLen + remainingLen;

        // Shift data: Move Frag 2 payload to the start of the data area
        Buffer.MemoryCopy(buf + headersLen + splitAt, buf + headersLen, remainingLen, remainingLen);

        // CRITICAL FIX: Re-create the Span with the CORRECT size for Frag 2
        // We create a fresh span from the raw pointer to reset the navigator's boundaries
        Span<byte> frag2Raw = new(buf, frag2TotalSize);

        // Create new navigators. This avoids the OutOfRange exception because 
        // these navigators are fresh and aware of the frag2Raw boundaries.
        IPV4Packet frag2Ip = new(frag2Raw);

        // Set Fragment 2 Length in the header BEFORE calling GetPayload if your 
        // navigator logic relies on the Header.TotalLength field.
        frag2Ip.Header.SetTotalLength((ushort)frag2TotalSize);

        // Now safely get the TCP navigator
        TcpSegment frag2Tcp = new(frag2Ip.GetPayload());

        // Update Sequence Number for Frag 2
        frag2Tcp.Header.SequenceNumber = (uint)IPAddress.HostToNetworkOrder((int)(originalSeq + (uint)splitAt));

        // Final Checksum and Send
        WinDivertNative.WinDivertHelperCalcChecksums(ptr, (uint)frag2TotalSize, ref addr, 0);
        WinDivertNative.WinDivertSend(_handle, ptr, (uint)frag2TotalSize, out _, ref addr);

        LogSplitVisuals(payload, splitAt);
    }

    private static void LogSplitVisuals(Span<byte> payload, int splitAt)
    {
        var head = payload.Slice(Math.Max(0, splitAt - 8), Math.Min(8, splitAt));
        var tail = payload.Slice(splitAt, Math.Min(8, payload.Length - splitAt));

        string headStr = Encoding.ASCII.GetString(head.ToArray()).Replace("\0", ".");
        string tailStr = Encoding.ASCII.GetString(tail.ToArray()).Replace("\0", ".");

        Console.ForegroundColor = ConsoleColor.Yellow;
        Console.WriteLine($"[BYPASS] SNI Split: [...{headStr}] | [SPLIT] | [{tailStr}...] Offset: {splitAt}");
        Console.ResetColor();
    }

    private static void AuditLog(IPV4Packet ip, TcpSegment tcp, Span<byte> tls)
    {
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine($"\n[{DateTime.Now:HH:mm:ss}] INTERCEPTED TLS HANDSHAKE");
        Console.WriteLine($"[IP] {ip.Header.SourceIpString} -> {ip.Header.DestIpString}");
        Console.ResetColor();
    }
}