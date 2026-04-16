using Bypass.Layouts.NetworkLayer;
using System.Runtime.InteropServices;

namespace Bypass.Layouts
{
    public ref struct TcpSegment
    {
        private const int KnownHeaderSize = 20;
        public static bool TryParse(Span<byte> ipPayload, out TcpSegment segment)
        {
            segment = default;

            // 1. Initial bounds check for minimum fixed header
            if (ipPayload.Length < KnownHeaderSize)
                return false;

            // Create the segment to access the Data Offset (HeaderLength)
            segment = new TcpSegment(ipPayload);
            int headerLen = segment.Header.HeaderLength;

            // 2. Validate HeaderLength is sane (between 20 and 60 bytes)
            // and that the buffer is large enough to contain at least the header
            if (headerLen < KnownHeaderSize || headerLen > 60 || ipPayload.Length < headerLen)
            {
                segment = default;
                return false;
            }

            return true;
        }

        internal readonly Span<byte> _segmentBuffer;

        public readonly ref TcpHeader Header => ref MemoryMarshal.AsRef<TcpHeader>(_segmentBuffer);

        private TcpSegment(Span<byte> tcpData)
        {
            _segmentBuffer = tcpData;
        }

        /// <summary>
        /// Returns the actual Application Data (e.g., TLS Client Hello).
        /// Skips the TCP header and any TCP Options.
        /// </summary>
        public readonly Span<byte> GetPayload()
        {
            int offset = Header.HeaderLength;
            if (offset < 20 || offset > _segmentBuffer.Length)
                return [];

            return _segmentBuffer.Slice(offset);
        }

        public readonly int PayloadLength => _segmentBuffer.Length - Header.HeaderLength;

        public readonly string GetConnectionId<T>(T networkPacket) where T : INetworkPacket
        {
            string from = networkPacket.GetSource();
            string to = networkPacket.GetDestination();

            return $"{from}:{this.Header.PortSrc}->{to}:{this.Header.PortDst}";
        }

        public readonly string GetReverseConnectionId<T>(T networkPacket) where T : INetworkPacket
        {
            string from = networkPacket.GetSource();
            string to = networkPacket.GetDestination();
            return $"{to}:{this.Header.PortDst}->{from}:{this.Header.PortSrc}";
        }
    }
}