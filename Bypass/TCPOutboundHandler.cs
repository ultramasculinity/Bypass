using Bypass.ChainOfResp;
using Bypass.ChainOfResp.TCP;
using Bypass.Layouts.NetworkLayer;
using System.Runtime.InteropServices;
using WinDivertWrapper;

namespace Bypass
{
    internal unsafe class TCPOutboundHandler<T> where T : IChainProcessor
    {
        private IntPtr _handle = IntPtr.Zero;
        private readonly bool _running = true;
        private const uint bufferSize = 65535;
        private IntPtr packetBuffer;
        private WinDivertAddress addr;
        private T _cp;


        public TCPOutboundHandler(T chain)
        {
            string filter = "outbound and tcp and tcp.PayloadLength > 0 and !impostor";
            _handle = WinDivertNative.WinDivertOpen(filter, WinDivertLayer.Network, 0, WinDivertFlags.None);

            if (_handle == IntPtr.Zero || (long)_handle == -1)
            {
                "[-] CRITICAL: Admin rights required.".Alert();
                throw new InvalidOperationException("Admin rights required");
            }

            packetBuffer = Marshal.AllocHGlobal((int)bufferSize);
            addr = new();
            _cp = chain;
        }

        public void Run()
        {
            try
            {
                WinDivertParameters _params = new()
                {
                    Handle = _handle,
                    PacketBuffer = packetBuffer,
                };
                // do the job here.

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
                            $"Invalid parsing happened.".Alert();
                        }
                    }
                    catch (Exception ex)
                    {
                        ex.Message.Alert();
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
}
