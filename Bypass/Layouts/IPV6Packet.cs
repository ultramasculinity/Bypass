using System;
using System.Runtime.InteropServices;

namespace Bypass.Layouts
{
    public readonly ref struct IPV6Packet
    {
        private readonly Span<byte> _packetBuffer;
        private const int FixedHeaderSize = 40;

        // Direct access to the IPv6 Header fields
        public readonly ref IPv6Header Header => ref MemoryMarshal.AsRef<IPv6Header>(_packetBuffer);

        public IPV6Packet(Span<byte> buffer)
        {
            _packetBuffer = buffer;
        }

        /// <summary>
        /// Returns a Slice of the buffer containing only the Payload.
        /// IPv6 PayloadLength refers to everything following the 40-byte header.
        /// </summary>
        public Span<byte> GetPayload()
        {
            // IPv6 PayloadLength is Big Endian in the header, 
            // but your header struct likely handles the conversion or you'll need BinaryPrimitives.
            int payloadLength = Header.PayloadLength;

            // Safety check: ensure the buffer actually contains what the header claims
            if (FixedHeaderSize + payloadLength > _packetBuffer.Length || payloadLength < 0)
                return Span<byte>.Empty;

            return _packetBuffer.Slice(FixedHeaderSize, payloadLength);
        }

        public readonly unsafe byte* GetTcpPointer(byte* basePtr)
        {
            return basePtr + FixedHeaderSize;
        }
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    public struct IPv6Header
    {
        // Version (4 bits), Traffic Class (8 bits), Flow Label (20 bits)
        // Usually handled as a single uint to manage bit-fields
        private uint _versionClassFlow;

        public ushort PayloadLength;    // Length of the payload (Big Endian)
        public byte NextHeader;         // Protocol (6 for TCP, 17 for UDP)
        public byte HopLimit;           // Similar to TTL

        // IPv6 Addresses are 16 bytes each
        public Guid SourceAddress;
        public Guid DestinationAddress;

        public int Version => (int)((_versionClassFlow >> 28) & 0x0F);
    }
}