using Bypass.Layouts;
using Bypass.Layouts.NetworkLayer;
using System;

namespace Bypass
{
    public unsafe static class TcpExtensions
    {
        public const int PacketSizeTrashhold = 1400;
        private static readonly Random _random = new();

        public static List<byte[]> SplitRecursive<T>(this ref TcpSegment lastTcpSegment,
                 Span<byte> tlspayload, uint seq, ref T lastPacket, bool isLastPacket = false, int middle = 0) where T : struct, INetworkPacket
        {
            if (tlspayload.Length > PacketSizeTrashhold)
            {
                middle = middle == 0 ? tlspayload.Length / 2 : middle;
                List<byte[]> left = lastTcpSegment.SplitRecursive(tlspayload[..middle], seq, ref lastPacket);
                List<byte[]> right = lastTcpSegment.SplitRecursive(tlspayload[middle..], (uint)(seq + middle),  ref lastPacket, true);

                return [.. left, .. right];
            }

            int ipHeaderLength = lastPacket.GetHeaderLength();
            int networkPlusTransportLayerSize = ipHeaderLength + lastTcpSegment.Header.HeaderLength;

            byte[] IpPacketBuffer = new byte[tlspayload.Length + networkPlusTransportLayerSize];

            new Span<byte>(lastPacket.GetAddress(), networkPlusTransportLayerSize).CopyTo(IpPacketBuffer.AsSpan());

            tlspayload.CopyTo(IpPacketBuffer.AsSpan(networkPlusTransportLayerSize));

            T ipPacketMapping = default;

            fixed (byte* ptr = IpPacketBuffer)
            {
                ipPacketMapping.Initialize(ptr, (uint)networkPlusTransportLayerSize);
                ipPacketMapping.SetPayloadLength((ushort)(lastTcpSegment.Header.HeaderLength + tlspayload.Length));
                ipPacketMapping.AdjustIpV4Id();

                if (!TcpSegment.TryParse(ipPacketMapping.GetPayload(), out TcpSegment segmentMapping))
                {
                    "Failed To parse TcpSegment".Alert();
                }
                segmentMapping.Header.Seq = seq;

                if (!isLastPacket) segmentMapping.EnsureNonPush();
            }

            return [IpPacketBuffer];
        }

        public static void EnsureNonPush(this ref TcpSegment segment) => segment.Header.Flags &= 0xF7;

        public static void AdjustIpV4Id<T>(this T packet) where T : struct, INetworkPacket
        {
            if (packet is IPV4Packet ipV4Packet)
            {
                ipV4Packet.Header.Id = (ushort)_random.Next(0, ushort.MaxValue / 2);
            }
        }
    }
}