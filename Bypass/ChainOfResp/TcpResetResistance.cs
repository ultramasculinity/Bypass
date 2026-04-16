using Bypass.Layouts;
using Bypass.Layouts.NetworkLayer;
using System.Runtime.CompilerServices;
using WinDivertWrapper;
using static Bypass.Layouts.TlsFrameHelper;

namespace Bypass.ChainOfResp
{
    internal unsafe class TcpResetResistance(IChainProcessor? next) : IChainProcessor
    {
        private readonly TimeSpan _trashhold = TimeSpan.FromMilliseconds(10);
        private readonly IChainProcessor? _next = next;

        private Dictionary<string, (TcpSequense seq, byte[] data)> waitingForHandshake = [];
        private struct TcpSequense
        {
            public uint Seq;
            public uint ExpectedSeq;
        }

        public void Process<T>(T packet, ref WinDivertParameters _params) where T : INetworkPacket
        {
            Span<byte> payload = packet.GetPayload();
            if (!TcpSegment.TryParse(payload, out TcpSegment segment))
            {
                throw new InvalidOperationException("Only TCP packets expected");
            }
            string connectionId = segment.GetConnectionId(packet);
            Span<byte> tlsPaylaod = segment.GetPayload();

            if (waitingForHandshake.TryGetValue(connectionId, out (TcpSequense seq, byte[] data) val)
                && val.seq.ExpectedSeq == segment.Header.Seq)
            {
                tlsPaylaod.CopyTo(val.data.AsSpan(val.data.Length - tlsPaylaod.Length));
                tlsPaylaod = val.data;
                waitingForHandshake.Remove(connectionId);
            }

            TlsFrameHeader header = new();


            if (tlsPaylaod.Length >= 9
                && (TlsHandshakeType)tlsPaylaod[5] == TlsHandshakeType.ClientHello
                && TryGetFrameHeader(tlsPaylaod, ref header)
                && header.Type == TlsContentType.Handshake)
            {
                if (tlsPaylaod.Length < header.Length)
                {
                    byte[] storage = new byte[header.Length];
                    tlsPaylaod.CopyTo(storage);
                    uint expectedSequenceNumber = (uint)(segment.Header.Seq + tlsPaylaod.Length);
                    waitingForHandshake[connectionId] =
                        (new TcpSequense { Seq = segment.Header.Seq, ExpectedSeq = expectedSequenceNumber }, storage);
                }
                else
                {
                    SplitAndSend(tlsPaylaod, typeof(T) == typeof(IPV4Packet), val.seq.Seq);
                }
            }

            this._next?.Process(packet, ref _params);
        }

        public void SplitAndSend(Span<byte> fullTlsData,bool isV4Transport, uint seqNum, WinDivertParameters _params)
        {
            TlsFrameInfo info = default;
            if (!TryGetFrameInfo(fullTlsData, ref info, ProcessingOptions.All, default))
            {
                "Failed to parse tlc client hello".Alert();
                return;
            }

            info.TargetName.LogPayload();
            if(seqNum == 0)
            {
                "sequence num is zero".Alert();
            }

            byte* start = (byte*)Unsafe.AsPointer(ref fullTlsData[0]);
            byte* sni = info.TargetNamePointer;
            byte* end = start + fullTlsData.Length;

            ($"tls payload start 0x{(ulong)start:X} \n" +
             $"sni start at      0x{(ulong)sni:X} \n" +
             $"sni ends at       0x{(ulong)(sni + info.TargetName.Length):X} \n" +
             $"tls payload ends  0x{(ulong)end:X}").LogPayload();

            
        }
    }
}