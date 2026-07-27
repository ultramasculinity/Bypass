using Bypass.Layouts;
using Bypass.Layouts.NetworkLayer;
using WinDivertWrapper;
using static Bypass.ChainOfResp.TCP.TcpResetResistance;
using static Bypass.Layouts.TlsFrameHelper;

namespace Bypass.ChainOfResp.TCP
{
    internal unsafe class ShuffleSNI : IChainProcessor
    {
        private readonly Random _random = new();

        private readonly Dictionary<string, (TcpSequense seq, byte[] data)> waitingForHandshake = [];

        private readonly IChainProcessor _next;

        public ShuffleSNI(IChainProcessor next)
        {
            _next = next;
        }

        public void Process<T>(ref T packet, ref WinDivertParameters _params) where T : struct, INetworkPacket
        {
            Span<byte> payload = packet.GetPayload();
            if (!TcpSegment.TryParse(payload, out TcpSegment segment))
            {
                throw new InvalidOperationException("Only TCP packets expected");
            }

            string connectionId = segment.GetConnectionId(packet);
            GetSegmentPayload(connectionId, ref segment, out Span<byte> tlsPaylaod, out TcpSequense seq);

            TlsFrameHeader header = default;
            TlsFrameInfo info = default;

            if (!_params.Address.Outbound)
            {
                $"{connectionId} packet claimed to be not outbound!".Alert();
            }

            if (tlsPaylaod.Length >= 9
                && (TlsHandshakeType)tlsPaylaod[5] == TlsHandshakeType.ClientHello
                && TryGetFrameHeader(tlsPaylaod, ref header)
                && header.Type == TlsContentType.Handshake)
            {
                if (tlsPaylaod.Length < header.Length)
                {
                    CaptureFirstPartOfHandshake(ref header, ref segment, tlsPaylaod, connectionId);
                    $"Got first chunk for {connectionId} Client Hello. Waiting for second.".Info();
                }
                else if(TryGetFrameInfo(tlsPaylaod, ref info, ProcessingOptions.All, default))
                {
                    $"{connectionId} Fully Assembled. SNI is {info.TargetName}".Info();
                    info.TargetName.LogPayload();
                }
                else
                {
                    "Failed to parce TLC Client Hello".Alert();
                }
            }

            _next?.Process(ref packet, ref _params);
            return;
        }

        private void CaptureFirstPartOfHandshake(
                        ref TlsFrameHeader header,
                        ref TcpSegment segment,
                        Span<byte> tlsPaylaod,
                        string connectionId)
        {
            byte[] storage = new byte[header.Length];
            tlsPaylaod.CopyTo(storage);
            TcpSequense seq = new()
            {
                Seq = segment.Header.Seq,
                Length = (uint)tlsPaylaod.Length
            };
            waitingForHandshake[connectionId] = (seq, storage);
        }


        private bool GetSegmentPayload(string connectionId, ref TcpSegment segment, out Span<byte> tlsPaylaod, out TcpSequense sequence)
        {
            sequence = default;
            tlsPaylaod = segment.GetPayload();
            bool affected;
            if (affected = waitingForHandshake.TryGetValue(connectionId, out (TcpSequense seq, byte[] data) val) && val.seq.ExpectedSeq == segment.Header.Seq)
            {
                tlsPaylaod.CopyTo(val.data.AsSpan(val.data.Length - tlsPaylaod.Length));
                tlsPaylaod = val.data;
                waitingForHandshake.Remove(connectionId);
                sequence = val.seq;
                $"Packet was reassembled...{connectionId}".Info();
            }
            return affected;
        }
    }
}
