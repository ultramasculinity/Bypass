using Bypass.Layouts;
using Bypass.Layouts.NetworkLayer;
using System;
using System.Text;
using WinDivertWrapper;

namespace Bypass
{
    public unsafe static class TcpExtensions
    {
        private const string Not = " not";
        public const int PacketSizeTrashhold = 1400;
        private static readonly Random _random = new();

        public static List<byte[]> SplitRecursive<T>(this ref TcpSegment lastTcpSegment,
                 Span<byte> tlspayload, uint seq, ref T lastPacket, bool isLastPacket = false, int middle = 0) where T : struct, INetworkPacket
        {
            if (tlspayload.Length > PacketSizeTrashhold)
            {
                middle = middle == 0 ? tlspayload.Length / 2 : middle;
                List<byte[]> left = lastTcpSegment.SplitRecursive(tlspayload.Slice(0,middle), seq, ref lastPacket);
                List<byte[]> right = lastTcpSegment.SplitRecursive(tlspayload.Slice(middle), (uint)(seq + middle),  ref lastPacket, true);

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

        public static bool SendPackets(this List<byte[]> packets, WinDivertParameters _params)
        {
            WinDivertAddress cp = _params.Address;
            cp.Impostor = true;

            WinDivertParameters alter = new()
            {
                Handle = _params.Handle,
                Address = ref cp,
            };

            StringBuilder sb = new("Packets are sent.........");
            bool success = true;
            for (int i = 0; i < packets.Count; i++)
            {
                byte[] packetBuffer = packets[i];
                fixed (byte* ptr = packetBuffer)
                {
                    nint bufferPointer = (nint)ptr;
                    WinDivertNative.WinDivertHelperCalcChecksums(bufferPointer, (uint)packetBuffer.Length, ref alter.Address, (ulong)(WinDivertChecksumFlags.NoIP | WinDivertChecksumFlags.NoICMP | WinDivertChecksumFlags.NoICMPv6 | WinDivertChecksumFlags.NoUDP));
                    bool isSent = WinDivertNative.WinDivertSend(alter.Handle, bufferPointer, (uint)packetBuffer.Length, out _, ref alter.Address);
                    sb.Append($"{packetBuffer.Length} bytes are{(isSent ? string.Empty : Not)} sent| ");
                    success &= isSent;
                }
            }
            sb.ToString().Info();

            return success;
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