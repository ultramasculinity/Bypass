using System;
using System.Runtime.InteropServices;

namespace Bypass.Layouts
{
    public ref struct TcpSegment
    {
        private readonly Span<byte> _segmentBuffer;

        public readonly ref TcpHeader Header => ref MemoryMarshal.AsRef<TcpHeader>(_segmentBuffer);

        public TcpSegment(Span<byte> tcpData)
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
                return Span<byte>.Empty;

            return _segmentBuffer.Slice(offset);
        }

        public readonly int PayloadLength => _segmentBuffer.Length - Header.HeaderLength;
    }
}