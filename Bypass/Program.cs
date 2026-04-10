using Bypass;
using Bypass.Layouts;
using Bypass.Layouts.NetworkLayer;
using System;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using WinDivertWrapper;
using static System.Net.Security.TlsFrameHelper;

unsafe class Program
{
    private static IntPtr _handle = IntPtr.Zero;
    private static readonly bool _running = true;
    private static IntPtr packetBuffer;

    static void Main(string[] args)
    {

        Console.Title = "TLS SNI AUDITOR v1.0";
        Console.WriteLine("--- TLS SNI SNIFFER (v4/v6) ---");

        // Filter: Outbound HTTPS traffic
        //outbound and tcp.DstPort == 443 and tcp.PayloadLength > 0
        string filter = "outbound and tcp and (tcp.PayloadLength > 0)";
        _handle = WinDivertNative.WinDivertOpen(filter, WinDivertLayer.Network, 0, WinDivertFlags.None);

        if (_handle == IntPtr.Zero || (long)_handle == -1)
        {
            Console.WriteLine("[-] CRITICAL: Admin rights required.");
            return;
        }

        uint bufferSize = 65535;
        packetBuffer = Marshal.AllocHGlobal((int)bufferSize);
        WinDivertAddress addr = new();

        try
        {
            while (_running)
            {
                if (WinDivertNative.WinDivertRecv(_handle, packetBuffer, bufferSize, out uint recvLen, ref addr))
                {
                    byte* pointer = (byte*)packetBuffer.ToPointer();

                    byte version = (byte)(pointer[0] >> 4);

                    if (version == 4)
                    {
                        IPV4Packet ipv4 = new(pointer, recvLen);
                        ProcessPacket(ipv4, ref recvLen, ref addr);
                    }
                    else if (version == 6)
                    {
                        IPV6Packet ipv6 = new(pointer, recvLen);
                        ProcessPacket(ipv6, ref recvLen, ref addr);
                    }
                    else
                    {
                        Console.ForegroundColor = ConsoleColor.Red;
                        Console.WriteLine($"Invalid parsing happened.");
                        Console.ResetColor();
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


    private static void ProcessPacket<T>(T packet, ref uint recvLen, ref WinDivertAddress addr) where T : INetworkPacket
    {
        Span<byte> tcpBuffer = packet.GetPayload();
        if (!TcpSegment.TryParse(tcpBuffer, out TcpSegment segment)) return;

        TryGetFullTlsQuery(segment, packet);

        WinDivertNative.WinDivertSend(_handle, packetBuffer, recvLen, out _, ref addr);
    }

    private static Dictionary<string, (uint, byte[])> reassembly = new();

    private static bool TryGetFullTlsQuery<T>(TcpSegment segment, T networkPacket) where T : INetworkPacket
    {
        Span<byte> currentPayload = segment.GetPayload();
        if (currentPayload.IsEmpty) return false;

        string id = segment.GetConnectionId(networkPacket);
        ReadOnlySpan<byte> tlsData;
        byte[] combinedData = null;

        // 1. STATEFUL REASSEMBLY CHECK
        // Check if this packet is the mathematical continuation of a previous fragment
        if (reassembly.TryGetValue(id, out (uint expectedSeq, byte[] data) state))
        {
            if (segment.Header.Seq == state.expectedSeq)
            {
                combinedData = new byte[state.data.Length + currentPayload.Length];
                Buffer.BlockCopy(state.data, 0, combinedData, 0, state.data.Length);
                currentPayload.CopyTo(combinedData.AsSpan(state.data.Length));

                tlsData = combinedData;
                reassembly.Remove(id); // Remove temporarily; we will re-add if still incomplete
            }
            else
            {
                // Out of order or retransmission; for SNI sniffing we usually 
                // drop and wait for the correct sequence.
                tlsData = currentPayload;
            }
        }
        else
        {
            tlsData = currentPayload;
        }

        TlsFrameInfo info = default;
        // TryGetFrameHeader reads the first 5 bytes (Record Header)
        if (!TryGetFrameHeader(tlsData, ref info.Header)) return false;

        // 2. VALIDATE HANDSHAKE & CLIENT HELLO
        // Check if it's a Handshake (0x16) and has enough room for the Handshake Header (4 bytes)
        if (info.Header.Type == TlsContentType.Handshake && tlsData.Length >= 9)
        {
            info.HandshakeType = (TlsHandshakeType)tlsData[5];

            if (info.HandshakeType == TlsHandshakeType.ClientHello)
            {
                // CRITICAL OFFSET: 
                // Bytes 0-4: TLS Record Header
                // Bytes 5-8: Handshake Header (Type + 3-byte Length)
                // Byte 9+:   The actual ClientHello body (Version, Random, etc.)
                var clientHelloBody = tlsData.Slice(9);

                // Try to parse the SNI even if truncated (Best Effort)
                if (TryParseClientHello(clientHelloBody, ref info, ProcessingOptions.All, null))
                {
                    if (!string.IsNullOrEmpty(info.TargetName))
                    {
                        LogSniFound(networkPacket, info.TargetName);
                        return true;
                    }
                }

                // 3. STORAGE LOGIC (If SNI not found and packet is fragmented)
                // Total expected size = Record Header (5) + info.Header.Length
                int totalExpectedRecordSize = info.Header.Length + 5;

                if (tlsData.Length < totalExpectedRecordSize)
                {
                    byte[] dataToStore = new byte[tlsData.Length];
                    tlsData.CopyTo(dataToStore);

                    // Next Seq = Current packet's Seq + the bytes we just received in this packet
                    uint nextExpectedSeq = segment.Header.Seq + (uint)currentPayload.Length;

                    reassembly[id] = (nextExpectedSeq, dataToStore);
                }
            }
        }

        return false;
    }

    private static void LogSniFound<T>(T networkPacket, string sni) where T : INetworkPacket
    {
        networkPacket.LogPath();
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine($"[SNI FOUND] {sni}");
        Console.ResetColor();
    }
}