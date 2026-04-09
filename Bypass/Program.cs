using System;
using System.Runtime.InteropServices;
using System.Net;
using System.Text;
using System.Net.Security;
using WinDivertWrapper;
using Bypass.Layouts.NetworkLayer;
using Bypass;
using System.Runtime.CompilerServices;

unsafe class Program
{
    private static IntPtr _handle = IntPtr.Zero;
    private static readonly bool _running = true;

    static void Main(string[] args)
    {
        Console.Title = "TLS SNI AUDITOR v1.0";
        Console.WriteLine("--- TLS SNI SNIFFER (v4/v6) ---");

        // Filter: Outbound HTTPS traffic
        //outbound and tcp.DstPort == 443 and tcp.PayloadLength > 0
        string filter = "true";
        _handle = WinDivertNative.WinDivertOpen(filter, WinDivertLayer.Network, 0, WinDivertFlags.None);

        if (_handle == IntPtr.Zero || (long)_handle == -1)
        {
            Console.WriteLine("[-] CRITICAL: Admin rights required.");
            return;
        }

        uint bufferSize = 65535;
        IntPtr packetBuffer = Marshal.AllocHGlobal((int)bufferSize);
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
                        IPV4Packet ipv4  = new(pointer, recvLen);

                        ipv4.LogPath();
                    }
                    else if (version == 6)
                    {
                        IPV6Packet ipv6 = new(pointer, recvLen);
                        ipv6.LogPath();
                    }
                    else
                    {
                        Console.ForegroundColor = ConsoleColor.Red;
                        Console.WriteLine($"Invalid parsing happened.");
                        Console.ResetColor();
                    }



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






}