using System.Buffers.Binary;
using System.Net;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Bypass.Layouts.NetworkLayer
{
    public unsafe readonly struct IPV6Packet : INetworkPacket
    {
        private readonly byte* _packetBuffer;
        private const int FixedHeaderSize = 40;

        public readonly ref IPv6Header Header => ref Unsafe.AsRef<IPv6Header>(_packetBuffer);

        public IPV6Packet(byte* buffer, uint claimedLength)
        {
            _packetBuffer = buffer;

            // Basic sanity check
            if (claimedLength < FixedHeaderSize || claimedLength != (uint)(Header.PayloadLength + FixedHeaderSize))
            {
                // Note: In production, you'd likely log or throw here
            }
        }

        public Span<byte> GetPayload()
        {
            int offset = GetTcpOffset();
            // The payload length must be adjusted if extension headers were skipped
            int actualPayloadLength = Header.PayloadLength - (offset - FixedHeaderSize);
            return new Span<byte>(_packetBuffer + offset, Math.Max(0, actualPayloadLength));
        }

        /// <summary>
        /// Calculates the actual start of the Upper Layer Protocol (TCP) 
        /// by skipping IPv6 Extension Headers.
        /// </summary>
        private int GetTcpOffset()
        {
            int currentOffset = FixedHeaderSize;
            byte nextHeader = Header.NextHeader;

            // Skip common extension headers to find the actual TCP segment
            // 0: Hop-by-Hop, 43: Routing, 44: Fragment, 60: Destination Options
            while (nextHeader == 0 || nextHeader == 43 || nextHeader == 44 || nextHeader == 60)
            {
                // Each extension header has a 'Next Header' byte and a 'Header Ext Len' byte
                // The length is (N+1) * 8 bytes
                byte extLenFactor = _packetBuffer[currentOffset + 1];
                nextHeader = _packetBuffer[currentOffset];
                currentOffset += (extLenFactor + 1) * 8;
            }

            return currentOffset;
        }

        public string GetSource() => this.Header.SourceAddress();

        public string GetDestination() => this.Header.DestinationAddress();
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    public unsafe struct IPv6Header
    {
        private readonly uint _versionClassFlow;
        private readonly ushort _payloadLength;

        public byte NextHeader;
        public byte HopLimit;

        public Int128 _sourceAddress;
        public Int128 _destinationAddress;

        public readonly string SourceAddress()
        {
            Int128 inverted = BinaryPrimitives.ReverseEndianness(_sourceAddress);
            return new IPAddress(new Span<byte>(&inverted, 16)).ToString();
        }

        public readonly string DestinationAddress()
        {
            Int128 inverted = BinaryPrimitives.ReverseEndianness(_destinationAddress);
            return new IPAddress(new Span<byte>(&inverted, 16)).ToString();
        }

        public readonly ushort PayloadLength => BinaryPrimitives.ReverseEndianness(_payloadLength);
        public readonly int Version => (int)((BinaryPrimitives.ReverseEndianness(_versionClassFlow) >> 28) & 0x0F);
    }
}