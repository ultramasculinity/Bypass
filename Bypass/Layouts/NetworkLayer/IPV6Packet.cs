using System;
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

            // Fixed: Use the Host-Order PayloadLength property for the comparison
            if (claimedLength != (uint)(Header.PayloadLength + FixedHeaderSize))
            {
                "Either malformed packet, or wrong parsing".Alert();
            }
        }

        public Span<byte> GetPayload()
        {
            // Fixed: Offset the pointer by FixedHeaderSize before creating the Span
            return new Span<byte>(_packetBuffer + FixedHeaderSize, Header.PayloadLength);
        }

        public readonly byte* GetTcpPointer(byte* basePtr)
        {
            return basePtr + FixedHeaderSize;
        }

        public string GetSource()
        {
            // Note: Guid.ToString() will include hyphens unlike standard IPv6 notation
            return this.Header.SourceAddress().ToString();
        }

        public string GetDestination()
        {
            return this.Header.DestinationAddress().ToString();
        }
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    public unsafe struct IPv6Header
    {
        private readonly uint _versionClassFlow;

        // Internal field for raw Big-Endian value
        private readonly ushort _payloadLength;

        public byte NextHeader;
        public byte HopLimit;

        public Int128 _sourceAddress;
        public Int128 _destinationAddress;

        public readonly string SourceAddress()
        {
            Int128 inverted = BinaryPrimitives.ReverseEndianness(this._sourceAddress);
            return new IPAddress(new Span<byte>(&inverted, 16)).ToString();
        }
        public readonly string DestinationAddress()
        {
            Int128 inverted = BinaryPrimitives.ReverseEndianness(this._destinationAddress);
            return new IPAddress(new Span<byte>(&inverted, 16)).ToString();
        }

        // Fixed: Correctly handle Big-Endian to Little-Endian conversion for x64
        public readonly ushort PayloadLength => BinaryPrimitives.ReverseEndianness(_payloadLength);

        public readonly int Version => (int)((BinaryPrimitives.ReverseEndianness(_versionClassFlow) >> 28) & 0x0F);
    }
}