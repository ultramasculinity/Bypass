using Bypass;
using Bypass.ChainOfResp;
using Bypass.Layouts.NetworkLayer;
using System.Runtime.InteropServices;
using WinDivertWrapper;

unsafe class Program
{
    internal static IntPtr _handle = IntPtr.Zero;
    internal static readonly bool _running = true;
    internal const uint bufferSize = 65535;
    internal static IntPtr packetBuffer;

    static void Main(string[] args)
    {
        Console.Title = "TLS SHUFFLE v1.0";
        Console.WriteLine("--- TLS SNI SHUFFLE (v4/v6) ---");        
        string filter = "outbound and tcp and tcp.PayloadLength > 0 and !impostor";
        _handle = WinDivertNative.WinDivertOpen(filter, WinDivertLayer.Network, 0, WinDivertFlags.None);

        if (_handle == IntPtr.Zero || (long)_handle == -1)
        {
            Console.WriteLine("[-] CRITICAL: Admin rights required.");
            return;
        }

        StartLogging();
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
            while (_running && WinDivertNative.WinDivertRecv(_handle, packetBuffer, bufferSize, out uint recvLen, ref addr))
            {
                
                byte* pointer = (byte*)packetBuffer.ToPointer();

                byte version = (byte)(pointer[0] >> 4);
                _params.PacketLength = recvLen;
                _params.Address = ref addr;

                try
                {
                    if (version == 4)
                    {
                        IPV4Packet ipv4 = new(pointer, recvLen);
                        _cp.Process(ref ipv4, ref _params);
                    }
                    else if (version == 6)
                    {
                        IPV6Packet ipv6 = new(pointer, recvLen);
                        _cp.Process(ref ipv6, ref _params);
                    }
                    else
                    {
                        Console.ForegroundColor = ConsoleColor.Red;
                        Console.WriteLine($"Invalid parsing happened.");
                        Console.ResetColor();
                    }
                }
                catch(Exception ex)
                {
                    Console.WriteLine(ex.Message);
                }
            }
        }
        finally
        {
            Marshal.FreeHGlobal(packetBuffer);
            WinDivertNative.WinDivertClose(_handle);
        }
    }

    private static void StartLogging()
    {
        ThreadPool.QueueUserWorkItem(a =>
        {
            while (true)
            {
                while (Logging._logs.TryDequeue(out (ConsoleColor color, string log) item))
                {
                    Console.ForegroundColor = item.color;
                    Console.WriteLine(item.log);
                    Console.WriteLine();
                }
                Thread.Sleep(1);
            }
        });
    }

    private static TcpResetResistance SetupChain()
    {
        StandardSender sender = new(default);

        TcpResetResistance resist = new(sender);
        return resist;
    }
}