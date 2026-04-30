using Bypass.Layouts;
using Bypass.Layouts.NetworkLayer;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.Marshalling;
using System.Text;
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

            int split = (int)sni - (int)start;
            #endregion

            Span<byte> firstHalfHandhake = fullTlsData[..split];
            Span<byte> secondHalfHandhake = fullTlsData[split..];

            int ipHeaderLength = lastPacket.GetHeaderLength();
            int networkPlusTransportLayerSize = ipHeaderLength + lastTcpSegment.Header.HeaderLength;
            List<byte[]> packets = [..SplitRecursive(firstHalfHandhake, seq, ref lastTcpSegment, ref lastPacket),
                                    ..SplitRecursive(secondHalfHandhake, seq+(uint)firstHalfHandhake.Length, ref lastTcpSegment, ref lastPacket, true)];

            //Span<byte> assembled = EnsureSeqNums<T>(packets, seq).AsSpan();
            //if (!TryGetFrameInfo(assembled, ref info, ProcessingOptions.All, default))
            //{
            //    "Failed to parse tlc client hello".Alert();

            //    return false;
            //}
            WinDivertAddress cp = _params.Address;
            cp.Impostor = true;
            cp.IPChecksum = false;
            WinDivertParameters alter = new()
            {
                Handle = _params.Handle,
                Address = ref cp,
            };
            StringBuilder sb = new("Packets are sent -> ");
            for (int i = 0; i < packets.Count; i++)
            {
                byte[] packetBuffer = packets[i];
                IntPtr bufferPointer = (nint)Unsafe.AsPointer(ref packetBuffer[0]);
                WinDivertNative.WinDivertHelperCalcChecksums(bufferPointer, (uint)packetBuffer.Length, ref alter.Address, (ulong)(WinDivertChecksumFlags.NoIP | WinDivertChecksumFlags.NoICMP | WinDivertChecksumFlags.NoICMPv6 | WinDivertChecksumFlags.NoUDP));
                bool isSent = WinDivertNative.WinDivertSend(alter.Handle, bufferPointer, (uint)packetBuffer.Length, out _, ref alter.Address);
                sb.Append($"{i + 1} : {isSent}| ");
            }

            sb.ToString().Info();

            return true;
        }


        private byte[] EnsureSeqNums<T>(List<byte[]> packets, long expectedSeq) where T : struct, INetworkPacket
        {
            List<byte> result = new();
            StringBuilder sb = new();
            for (int i = 0; i < packets.Count; i++)
            {
                byte[] packetBuffer = packets[i];
                T packet = new();
                packet.Initialize((byte*)Unsafe.AsPointer(ref packetBuffer[0]), (uint)packetBuffer.Length, true);
                Span<byte> payload = packet.GetPayload();
                if (!TcpSegment.TryParse(payload, out TcpSegment segment))
                {
                    "Failed To parse TcpSegment".Alert();
                }
                long real = segment.Header.Seq;
                if (real != expectedSeq)
                {
                    sb.AppendLine($"for {i + 1} segment seq mismatch is {real - expectedSeq} bytes.");
                }
                Span<byte> chunk = segment.GetPayload();

                expectedSeq += (uint)chunk.Length;
                result.AddRange(chunk);
            }
            if (sb.Length > 0)
            {
                sb.ToString().Alert();
            }

            return result.ToArray();
        }

        public List<byte[]> SplitRecursive<T>(
            Span<byte> tlspayload,
            uint seq,
            ref TcpSegment lastTcpSegment,
            ref T lastPacket, bool isLastPacket = false) where T : struct, INetworkPacket
        {
            if (tlspayload.Length > PacketSizeTrashhold)
            {
                int middle = tlspayload.Length / 2;
                List<byte[]> left = SplitRecursive(tlspayload[..middle], seq, ref lastTcpSegment, ref lastPacket);
                List<byte[]> right = SplitRecursive(tlspayload[middle..], (uint)(seq + middle), ref lastTcpSegment, ref lastPacket, true);

                return [.. left, .. right];
            }

            int ipHeaderLength = lastPacket.GetHeaderLength();
            int networkPlusTransportLayerSize = ipHeaderLength + lastTcpSegment.Header.HeaderLength;

            byte[] IpPacketBuffer = new byte[tlspayload.Length + networkPlusTransportLayerSize];

            byte* packetPtr = lastPacket.GetAddress();

            Buffer.MemoryCopy(packetPtr, Unsafe.AsPointer(ref IpPacketBuffer[0]), networkPlusTransportLayerSize, networkPlusTransportLayerSize);
            Buffer.MemoryCopy(Unsafe.AsPointer(ref tlspayload[0]), Unsafe.AsPointer(ref IpPacketBuffer[networkPlusTransportLayerSize]),
                tlspayload.Length, tlspayload.Length);

            T firstIpPacket = default;
            firstIpPacket.Initialize((byte*)Unsafe.AsPointer(ref IpPacketBuffer[0]), (uint)networkPlusTransportLayerSize);
            firstIpPacket.SetPayloadLength((ushort)(lastTcpSegment.Header.HeaderLength + tlspayload.Length));
            AdjustIpV4Id(firstIpPacket);

            if (!TcpSegment.TryParse(firstIpPacket.GetPayload(), out TcpSegment segment))
            {
                "Failed To parse TcpSegment".Alert();
            }
            segment.Header.Seq = seq;

            if (!isLastPacket) EnsureNonPush(ref segment);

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