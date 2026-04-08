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
        Console.Title = "TLS SNI AUDITOR v1.0";
        Console.WriteLine("--- TLS SNI SNIFFER (v4/v6) ---");

        // Filter: Outbound HTTPS traffic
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

                    // Determine IP Version (First 4 bits of the first byte)
                    byte version = (byte)(rawSpan[0] >> 4);
                    Span<byte> tcpPayload = Span<byte>.Empty;
                    string srcIp = "Unknown";
                    string dstIp = "Unknown";

                    if (version == 4)
                    {
                        IPV4Packet ip4 = new(rawSpan);
                        srcIp = ip4.Header.SourceIpString;
                        dstIp = ip4.Header.DestIpString;
                        tcpPayload = new TcpSegment(ip4.GetPayload()).GetPayload();
                    }
                    else if (version == 6)
                    {
                        IPV6Packet ip6 = new(rawSpan);
                        // Assuming IPv6Header has similar string conversion properties
                        srcIp = ip6.Header.SourceAddress.ToString();
                        dstIp = ip6.Header.DestinationAddress.ToString();
                        tcpPayload = new TcpSegment(ip6.GetPayload()).GetPayload();
                    }

                    // Process TLS if payload exists
                    if (!tcpPayload.IsEmpty)
                    {
                        TlsFrameHeader frameHeader = default;
                        if (TlsFrameHelper.TryGetFrameHeader(tcpPayload, ref frameHeader))
                        {
                            // We only care about Handshakes (ClientHello lives here)
                            if (frameHeader.Type == TlsContentType.Handshake)
                            {
                                TlsFrameHelper.TlsFrameInfo info = default;
                                if (TlsFrameHelper.TryGetFrameInfo(tcpPayload, ref info, TlsFrameHelper.ProcessingOptions.ServerName))
                                {
                                    if (!string.IsNullOrEmpty(info.TargetName))
                                    {
                                        LogSni(srcIp, dstIp, info.TargetName);
                                    }
                                }
                            }
                        }
                    }

                    // Always forward the packet as we are only auditing
                    WinDivertNative.WinDivertSend(_handle, packetBuffer, recvLen, out _, ref addr);
                }
            }
        }
        finally
        {
            Marshal.FreeHGlobal(packetBuffer);
            WinDivertNative.WinDivertClose(_handle);
        }
    }

    private static void LogSni(string src, string dst, string sni)
    {
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.Write($"[{DateTime.Now:HH:mm:ss}] ");
        Console.ResetColor();
        Console.Write($"{src} -> {dst} | ");
        Console.ForegroundColor = ConsoleColor.Green;
        Console.WriteLine($"SNI: {sni}");
        Console.ResetColor();
    }
}