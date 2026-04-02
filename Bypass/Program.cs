using System;
using System.Runtime.InteropServices;
using WinDivertWrapper; // Ensure this matches your namespace

class Program
{
    static void Main(string[] args)
    {
        // 1. Define the filter (Standard WinDivert syntax)
        string filter = "outbound and tcp.DstPort == 443";

        // 2. Open the handle (Network Layer, Priority 0, Sniff Mode)
        // Sniff mode means we get a COPY and don't block the actual traffic yet.
        IntPtr handle = WinDivertNative.WinDivertOpen(filter, WinDivertLayer.Network, 0, WinDivertFlags.Sniff);

        if (handle == IntPtr.Zero || handle == new IntPtr(-1))
        {
            int error = Marshal.GetLastWin32Error();
            Console.WriteLine($"[-] Failed to open WinDivert: Error {error}");
            if (error == 5) Console.WriteLine("[!] RUN AS ADMINISTRATOR!");
            return;
        }

        Console.WriteLine("[+] WinDivert handle opened. Sniffing HTTPS outbound...");
        Console.WriteLine("[+] Open a browser and go to any HTTPS site to see packets.");
        Console.WriteLine("[+] Press Ctrl+C to stop.");

        // Allocate a buffer for the packet (MTU Max)
        uint bufferSize = 65535 + 40;
        IntPtr packetBuffer = Marshal.AllocHGlobal((int)bufferSize);
        WinDivertAddress addr = new WinDivertAddress();

        try
        {
            while (true)
            {
                // 3. Receive a packet
                if (WinDivertNative.WinDivertRecv(handle, packetBuffer, bufferSize, out var recvLen, ref addr))
                {
                    // If successful, print some basic info from the WinDivertAddress struct
                    Console.WriteLine($"[PKT] Recv: {recvLen} bytes | Layer: {addr.Layer} | Outbound: {addr.Outbound} | IPv6: {addr.IPv6}");

                    // Note: Since we are in SNIFF mode, we DO NOT need to call WinDivertSend.
                    // The original packet is already moving through the network stack.
                }
                else
                {
                    Console.WriteLine($"[-] Recv failed: {Marshal.GetLastWin32Error()}");
                    break;
                }
            }
        }
        finally
        {
            // 4. Cleanup
            Marshal.FreeHGlobal(packetBuffer);
            WinDivertNative.WinDivertClose(handle);
            Console.WriteLine("[+] Handle closed. Driver unloaded.");
        }
    }
}