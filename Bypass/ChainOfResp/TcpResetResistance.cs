using Bypass.Layouts;
using Bypass.Layouts.NetworkLayer;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using WinDivertWrapper;
using static Bypass.Layouts.TlsFrameHelper;

namespace Bypass.ChainOfResp
{
    internal unsafe class TcpResetResistance(IChainProcessor? next) : IChainProcessor
    {
        private readonly IChainProcessor? _next = next;

        private readonly Dictionary<string, (TcpSequense seq, byte[] data)> waitingForHandshake = [];
        internal struct TcpSequense
        {
            public readonly uint ExpectedSeq => Seq + Length;
            public uint Seq;
            public uint Length;
        }

        public void Process<T>(ref T packet, ref WinDivertParameters _params) where T : struct, INetworkPacket
        {
            Span<byte> payload = packet.GetPayload();
            if (!TcpSegment.TryParse(payload, out TcpSegment segment))
            {
                throw new InvalidOperationException("Only TCP packets expected");
            }

            string connectionId = segment.GetConnectionId(packet);
            GetSegmentPayload(connectionId, out Span<byte> tlsPaylaod, ref segment, out TcpSequense seq);

            TlsFrameHeader header = new();

            if (tlsPaylaod.Length >= 9
                && (TlsHandshakeType)tlsPaylaod[5] == TlsHandshakeType.ClientHello
                && TryGetFrameHeader(tlsPaylaod, ref header)
                && header.Type == TlsContentType.Handshake)
            {
                if (tlsPaylaod.Length < header.Length)
                {
                    CaptureFirstPartOfHandshake(ref header, ref segment, tlsPaylaod, connectionId);
                }
                else
                {
                    SplitAndSend(tlsPaylaod, seq.Length == default ? segment.Header.Seq : seq.Seq, ref segment, ref packet, _params);
                }
            }

            this._next?.Process(ref packet, ref _params);
            return;
        }

        public void SplitAndSend<T>(
            Span<byte> fullTlsData,
            uint seq,
            ref TcpSegment lastTcpSegment,
            ref T lastPacket,
            WinDivertParameters _params) where T : struct, INetworkPacket
        {
            TlsFrameInfo info = default;
            #region SplitPreparation
            if (!TryGetFrameInfo(fullTlsData, ref info, ProcessingOptions.All, default))
            {
                "Failed to parse tlc client hello".Alert();
                return;
            }

            byte* start = (byte*)Unsafe.AsPointer(ref fullTlsData[0]);
            byte* sni = info.TargetNamePointer;
            byte* sniMiddle = sni + info.TargetName.Length / 2;

            //($"sni start at      0x{(ulong)sni:X} \n" +
            // $"sni middle at     0x{(ulong)sniMiddle:X} \n" +
            // $"sni ends at       0x{(ulong)(sni + info.TargetName.Length):X} \n").LogPayload();

            info.TargetName.LogPayload();

            int split = (int)sniMiddle - (int)start;
            #endregion

            Span<byte> firstHalfHandhake = fullTlsData.Slice(0, split);
            Span<byte> secondHalfHandhake = fullTlsData.Slice(split);

            int ipHeaderLength = lastPacket.GetHeaderLength();
            int networkPlusTransportLayerSize = ipHeaderLength + lastTcpSegment.Header.HeaderLength;

            byte[] firstIpPacketBuffer = new byte[firstHalfHandhake.Length + networkPlusTransportLayerSize];
            byte[] secondIpPacketBuffer = new byte[secondHalfHandhake.Length + networkPlusTransportLayerSize];

            byte* packetPtr = lastPacket.GetAddress();

            Buffer.MemoryCopy(packetPtr, Unsafe.AsPointer(ref firstIpPacketBuffer[0]), networkPlusTransportLayerSize, networkPlusTransportLayerSize);
            Buffer.MemoryCopy(Unsafe.AsPointer(ref firstHalfHandhake[0]), Unsafe.AsPointer(ref firstIpPacketBuffer[networkPlusTransportLayerSize]),
                firstHalfHandhake.Length, firstHalfHandhake.Length);

            Buffer.MemoryCopy(packetPtr, Unsafe.AsPointer(ref secondIpPacketBuffer[0]), networkPlusTransportLayerSize, networkPlusTransportLayerSize);
            Buffer.MemoryCopy(Unsafe.AsPointer(ref secondHalfHandhake[0]), Unsafe.AsPointer(ref secondIpPacketBuffer[networkPlusTransportLayerSize]),
                secondHalfHandhake.Length, secondHalfHandhake.Length);

            T firstIpPacket = default;
            firstIpPacket.Initialize((byte*)Unsafe.AsPointer(ref firstIpPacketBuffer[0]), (uint)networkPlusTransportLayerSize);

            T secondIpPacket = default;
            secondIpPacket.Initialize((byte*)Unsafe.AsPointer(ref secondIpPacketBuffer[0]), (uint)networkPlusTransportLayerSize);

            firstIpPacket.SetPayloadLength((ushort)(lastTcpSegment.Header.HeaderLength + firstHalfHandhake.Length));
            secondIpPacket.SetPayloadLength((ushort)(lastTcpSegment.Header.HeaderLength + secondHalfHandhake.Length));

            #region Test Mapping Correctness
            Span<byte> payload1 = firstIpPacket.GetPayload();
            Span<byte> payload2 = secondIpPacket.GetPayload();

            if (!TcpSegment.TryParse(payload1, out TcpSegment segment1))
            {
                "Failed To parse TcpSegment1".Alert();
            }

            if (!TcpSegment.TryParse(payload2, out TcpSegment segment2))
            {
                "Failed To parse TcpSegment2".Alert();
            }

            segment1.Header.Seq = seq;

            segment2.Header.Seq = seq + (uint)payload1.Length;

            //byte[] check = new byte[segment1.PayloadLength + segment2.PayloadLength];
            //segment1.GetPayload().CopyTo(check);
            //segment2.GetPayload().CopyTo(check.AsSpan(segment1.PayloadLength));


            //if (check.Length != fullTlsData.Length)
            //{
            //    "Shit is happened".Alert();
            //}
            //for (int i = 0; i < check.Length; i++)
            //{
            //    if (check[i] != fullTlsData[i])
            //    {
            //        $"wooopsy at position {i} check[i] -> {check[i]}  and fullTlsData[i] -> {fullTlsData[i]}".Alert();
            //    }
            //}


            #endregion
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

        private bool GetSegmentPayload(string connectionId, out Span<byte> tlsPaylaod, ref TcpSegment segment, out TcpSequense sequence)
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
            }
            return affected;
        }
    }
}