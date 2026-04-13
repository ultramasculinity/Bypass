using Bypass;
using Bypass.ChainOfResp;
using Bypass.Layouts;
using Bypass.Layouts.NetworkLayer;
using System.Runtime.InteropServices;
using WinDivertWrapper;
using static Bypass.Layouts.TlsFrameHelper;

unsafe class Program
{
    internal static IntPtr _handle = IntPtr.Zero;
    internal static readonly bool _running = true;
    internal const uint bufferSize = 65535;
    internal static IntPtr packetBuffer;

    static void Main(string[] args)
    {
        Console.Title = "TLS SNI AUDITOR v1.0";
        Console.WriteLine("--- TLS SNI SNIFFER (v4/v6) ---");

        string filter = "(inbound and tcp) or (outbound and tcp and tcp.PayloadLength > 0)";
        _handle = WinDivertNative.WinDivertOpen(filter, WinDivertLayer.Network, 0, WinDivertFlags.None);

        if (_handle == IntPtr.Zero || (long)_handle == -1)
        {
            Console.WriteLine("[-] CRITICAL: Admin rights required.");
            return;
        }
        IChainProcessor _cp = SetupChain();

        packetBuffer = Marshal.AllocHGlobal((int)bufferSize);
        WinDivertAddress addr = new();
        WinDivertParameters _params = new()
        {
            Handle = _handle,
            PacketBuffer = packetBuffer,
        };

        try
        {
            while (_running)
            {
                if (WinDivertNative.WinDivertRecv(_handle, packetBuffer, bufferSize, out uint recvLen, ref addr))
                {
                    byte* pointer = (byte*)packetBuffer.ToPointer();

                    byte version = (byte)(pointer[0] >> 4);
                    _params.PacketLength = recvLen;
                    _params.Address = ref addr;// claryfy
                    if (version == 4)
                    {
                        IPV4Packet ipv4 = new(pointer, recvLen);
                        _cp.Process(ipv4,ref _params);
                    }
                    else if (version == 6)
                    {
                        IPV6Packet ipv6 = new(pointer, recvLen);
                        _cp.Process(ipv6,ref _params);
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

    private static IChainProcessor SetupChain()
    {
        StandardSender sender = new(default);

        TcpResetResistance resist = new TcpResetResistance(sender);
        return resist;
    }
}