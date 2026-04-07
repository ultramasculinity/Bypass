using System;
using System.Runtime.InteropServices;

namespace Bypass.Layouts
{
    public readonly ref struct IPV4Packet
    {
        private readonly Span<byte> _packetBuffer;

        // This gives us direct, high-speed access to the header fields
        public readonly ref IPv4Header Header => ref MemoryMarshal.AsRef<IPv4Header>(_packetBuffer);

        public IPV4Packet(Span<byte> buffer)
        {
            _packetBuffer = buffer;
        }

        /// <summary>
        /// Returns a Slice of the buffer containing only the Payload (TCP/UDP/ICMP).
        /// This automatically skips the IP Header and any IP Options.
        /// </summary>
        public Span<byte> GetPayload()
        {
            int offset = Header.HeaderLength;
            int length = Header.TotalLength - offset;

            // Safety check: ensure we don't slice out of bounds if packet is malformed
            if (offset < 20 || offset > _packetBuffer.Length || length < 0)
                return Span<byte>.Empty;

            return _packetBuffer.Slice(offset, length);
        }

        /// <summary>
        /// Returns the raw TCP segment starting pointer.
        /// </summary>
        public readonly unsafe byte* GetTcpPointer(byte* basePtr)
        {
            return basePtr + Header.HeaderLength;
        }
    }
}
