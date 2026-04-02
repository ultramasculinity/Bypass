using System;
using System.Runtime.InteropServices;
using System.Net;
using WinDivertWrapper;

class Program
{
    private static IntPtr _handle = IntPtr.Zero;
    private static bool _running = true;

    static void Main(string[] args)
    {
        // 1. Graceful Shutdown: Ensures WinDivertClose is called even if you hit Ctrl+C
        Console.CancelKeyPress += (s, e) => {
            e.Cancel = true;
            _running = false;
        };

        string filter = "outbound and tcp.DstPort == 443";

        // 2. Active Mode: Note the 'WinDivertFlags.None' (removed Sniff)
        // This stops packets in the kernel until we call WinDivertSend.
        _handle = WinDivertNative.WinDivertOpen(filter, WinDivertLayer.Network, 0, WinDivertFlags.None);

        if (_handle == IntPtr.Zero || _handle == new IntPtr(-1))
        {
            int error = Marshal.GetLastWin32Error();
            Console.WriteLine($"[-] Error {error}: Run as Admin.");
            return;
        }

        Console.WriteLine("[+] Interceptor Active. Port 443 Outbound. Press Ctrl+C to stop.");

        uint bufferSize = 65535 + 40;
        IntPtr packetBuffer = Marshal.AllocHGlobal((int)bufferSize);
        WinDivertAddress addr = new WinDivertAddress();

        try
        {
            while (_running)
            {
                if (WinDivertNative.WinDivertRecv(_handle, packetBuffer, bufferSize, out var recvLen, ref addr))
                {
                    // 3. Detailed Logging & Inspection
                    LogPacketDetails(packetBuffer, recvLen);

                    // 4. Manual Re-injection
                    // In active mode, if you don't call this, the packet is effectively dropped.
                    WinDivertNative.WinDivertSend(_handle, packetBuffer, recvLen, out _, ref addr);
                }
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[-] Loop Error: {ex.Message}");
        }
        finally
        {
            // 5. Cleanup
            Marshal.FreeHGlobal(packetBuffer);
            if (_handle != IntPtr.Zero)
            {
                WinDivertNative.WinDivertClose(_handle);
                Console.WriteLine("[+] Handle closed. Network flow restored.");
            }
        }
    }

    private static unsafe void LogPacketDetails(IntPtr ptr, uint len)
    {
        byte* buffer = (byte*)ptr.ToPointer();

        // --- IP Header Parsing ---
        // Version and IHL are in the first byte
        byte versionAndIhl = buffer[0];
        int ipHeaderLen = (versionAndIhl & 0x0F) * 4;

        // Source and Dest IPs (Offets 12 and 16)
        string srcIp = $"{buffer[12]}.{buffer[13]}.{buffer[14]}.{buffer[15]}";
        string dstIp = $"{buffer[16]}.{buffer[17]}.{buffer[18]}.{buffer[19]}";

        // --- TCP Header Parsing ---
        byte* tcpHeader = buffer + ipHeaderLen;
        int srcPort = (tcpHeader[0] << 8) | tcpHeader[1];
        int dstPort = (tcpHeader[2] << 8) | tcpHeader[3];

        // Data Offset (TCP Header Length) is the high 4 bits of offset 12
        int tcpHeaderLen = ((tcpHeader[12] >> 4) & 0x0F) * 4;

        // --- Payload Extraction ---
        int payloadOffset = ipHeaderLen + tcpHeaderLen;
        int payloadLen = (int)len - payloadOffset;

        Console.WriteLine($"\n[TCP] {srcIp}:{srcPort} -> {dstIp}:{dstPort} | Len: {len}");

        if (payloadLen > 0)
        {
            Console.Write("Payload: ");
            int previewLimit = Math.Min(payloadLen, 16);
            for (int i = 0; i < previewLimit; i++)
            {
                Console.Write($"{buffer[payloadOffset + i]:X2} ");
            }
            Console.WriteLine(payloadLen > 16 ? "..." : "");

            // Check for TLS Handshake (0x16 is Handshake, 0x03 is Version 3.x)
            if (buffer[payloadOffset] == 0x16 && buffer[payloadOffset + 1] == 0x03)
            {
                Console.WriteLine(" >> Detected TLS Client Hello!");
            }
        }
    }
}