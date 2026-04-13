using Bypass.Layouts;
using Bypass.Layouts.NetworkLayer;
using System.Diagnostics;
using WinDivertWrapper;

namespace Bypass.ChainOfResp
{
    internal class TcpResetResistance(IChainProcessor? next) : IChainProcessor
    {
        private readonly TimeSpan _trashhold = TimeSpan.FromMilliseconds(10);
        private readonly IChainProcessor? _next = next;

        private Dictionary<string, long> waitingForHandshake = [];
        public void Process<T>(T packet, ref WinDivertParameters _params) where T : INetworkPacket
        {
            Span<byte> payload = packet.GetPayload();
            if (!TcpSegment.TryParse(payload, out TcpSegment segment))
            {
                throw new InvalidOperationException("Only TCP packets expected");
            }

            if (_params.Address.Outbound)
            {
                Span<byte> tlsPaylaod = segment.GetPayload();
                TlsFrameHeader header = new();

                if (tlsPaylaod.Length >= 9
                    && TlsFrameHelper.TryGetFrameHeader(tlsPaylaod, ref header)
                    && header.Type == TlsContentType.Handshake
                    && (TlsHandshakeType)tlsPaylaod[5] == TlsHandshakeType.ClientHello)
                {
                    waitingForHandshake[segment.GetReverseConnectionId(packet)] = Stopwatch.GetTimestamp();
                    packet.LogPath();
                    Console.WriteLine("added to dictionary.");
                }
            }
            else
            {
                string id = segment.GetConnectionId(packet);
                if (waitingForHandshake.TryGetValue(id, out long time))
                {
                    waitingForHandshake.Remove(id);
                    if(segment.Header.IsRst /*&& Stopwatch.GetElapsedTime(time) < _trashhold*/)
                    {
                        Console.WriteLine("reser ingored");
                        return;
                    }
                }
            }
            this._next?.Process(packet, ref _params);
        }
    }
}
