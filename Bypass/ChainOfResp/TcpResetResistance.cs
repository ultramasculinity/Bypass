using Bypass.Layouts;
using Bypass.Layouts.NetworkLayer;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.Marshalling;
using WinDivertWrapper;
using static Bypass.Layouts.TlsFrameHelper;

namespace Bypass.ChainOfResp
{
    internal unsafe class TcpResetResistance(IChainProcessor? next) : IChainProcessor
    {
        private const int PacketSizeTrashhold = 1400;
        private readonly IChainProcessor? _next = next;

        private readonly Random _random = new();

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
                    return;
                }
                else if (SplitAndSend(tlsPaylaod, seq.Length == default ? segment.Header.Seq : seq.Seq, ref segment, ref packet, _params))
                {
                    $"all good for            {connectionId}".Info();
                    return;
                }
                $"something went wrong for {connectionId}".Alert();
            }

            this._next?.Process(ref packet, ref _params);
            return;
        }

        public bool SplitAndSend<T>(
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

                return false;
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



            //hypothetically should be in separate method.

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

            var cp1 = segment1.GetPayload();
            var cp2 = segment2.GetPayload();

            List<byte> parse = [.. cp1, .. cp2];

            if (!TryGetFrameInfo(CollectionsMarshal.AsSpan(parse), ref info, ProcessingOptions.All, default))
            {
                "Failed to parse tlc client hello".Alert();

                return false;
            }

            segment1.Header.Seq = seq;
            segment2.Header.Seq = seq + (uint)firstHalfHandhake.Length;
            uint diff = segment2.Header.Seq - segment1.Header.Seq;

            segment1.Header.Flags = 0x10;
            segment2.Header.Flags = 0x18;


            AdjustIpV4Id(firstIpPacket);
            AdjustIpV4Id(secondIpPacket);
            EnsureNonPush(ref segment1);

            WinDivertAddress cp = _params.Address;
            cp.Impostor = true;
            cp.IPChecksum = false;
            WinDivertParameters alter = new()
            {
                Handle = _params.Handle,
                PacketBuffer = (nint)Unsafe.AsPointer(ref firstIpPacketBuffer[0]),
                PacketLength = (uint)firstIpPacketBuffer.Length,
                Address = ref cp,
            };

            WinDivertNative.WinDivertHelperCalcChecksums(alter.PacketBuffer, alter.PacketLength, ref alter.Address, (ulong)(WinDivertChecksumFlags.NoIP | WinDivertChecksumFlags.NoICMP | WinDivertChecksumFlags.NoICMPv6 | WinDivertChecksumFlags.NoUDP));
            bool firstIsSent = WinDivertNative.WinDivertSend(alter.Handle, alter.PacketBuffer, alter.PacketLength, out _, ref alter.Address);

            alter.PacketBuffer = (nint)Unsafe.AsPointer(ref secondIpPacketBuffer[0]);
            alter.PacketLength = (uint)secondIpPacketBuffer.Length;

            WinDivertNative.WinDivertHelperCalcChecksums(alter.PacketBuffer, alter.PacketLength, ref alter.Address, (ulong)(WinDivertChecksumFlags.NoIP | WinDivertChecksumFlags.NoICMP | WinDivertChecksumFlags.NoICMPv6 | WinDivertChecksumFlags.NoUDP));
            bool secondIsSent = WinDivertNative.WinDivertSend(alter.Handle, alter.PacketBuffer, alter.PacketLength, out _, ref alter.Address);
            #endregion
            $"first part sent {secondIsSent}, second part is sent {firstIsSent}".Info();

            if (firstIpPacketBuffer.Length >= 1400 || secondIpPacketBuffer.Length >= 1400)
            {
                $"Length of one othe packets exseeds 1400 bytes. be ready to fail.".Alert();
            }
            return true;
        }

        public List<byte[]> SplitRecursive<T>(
            Span<byte> tlspayload,
            uint seq,
            ref TcpSegment lastTcpSegment,
            ref T lastPacket) where T : struct, INetworkPacket
        {
            if (tlspayload.Length > PacketSizeTrashhold)
            {
                int middle = tlspayload.Length / 2;
                List<byte[]> left = SplitRecursive(tlspayload.Slice(0, middle), seq, ref lastTcpSegment, ref lastPacket);
                List<byte[]> right = SplitRecursive(tlspayload.Slice(middle / 2), (uint)(seq + middle), ref lastTcpSegment, ref lastPacket);

                return [.. left, .. right];
            }

            int ipHeaderLength = lastPacket.GetHeaderLength();
            int networkPlusTransportLayerSize = ipHeaderLength + lastTcpSegment.Header.HeaderLength;

            byte[] IpPacketBuffer = new byte[tlspayload.Length + networkPlusTransportLayerSize];

            byte* packetPtr = lastPacket.GetAddress();

            Buffer.MemoryCopy(packetPtr, Unsafe.AsPointer(ref IpPacketBuffer[0]), networkPlusTransportLayerSize, networkPlusTransportLayerSize);
            Buffer.MemoryCopy(Unsafe.AsPointer(ref IpPacketBuffer[0]), Unsafe.AsPointer(ref IpPacketBuffer[networkPlusTransportLayerSize]),
                IpPacketBuffer.Length, IpPacketBuffer.Length);

            T firstIpPacket = default;
            firstIpPacket.Initialize((byte*)Unsafe.AsPointer(ref IpPacketBuffer[0]), (uint)networkPlusTransportLayerSize);

            Span<byte> payload1 = firstIpPacket.GetPayload();

            if (!TcpSegment.TryParse(payload1, out TcpSegment segment1))
            {
                "Failed To parse TcpSegment".Alert();
            }
            segment1.Header.Seq = seq;

            AdjustIpV4Id(firstIpPacket);
            EnsureNonPush(ref segment1);
            return [IpPacketBuffer];
        }

        private void EnsureNonPush(ref TcpSegment segment) => segment.Header.Flags &= 0xF7;

        private void AdjustIpV4Id<T>(T packet) where T : struct, INetworkPacket
        {
            if (packet is IPV4Packet ipV4Packet)
            {
                ipV4Packet.Header.Id = (ushort)this._random.Next(0, ushort.MaxValue / 2);
            }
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
                $"packet was reassembled {connectionId}".Info();
            }
            return affected;
        }
    }
}