using System;
using System.Buffers.Binary;
using System.Net;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Bypass.Layouts.NetworkLayer
{
    public unsafe readonly struct IPV4Packet : INetworkPacket
    {
        private readonly byte* _packetBuffer;

        public IPV4Packet(byte* buffer, uint claimedLength)
        {
            _packetBuffer = buffer;
            if(claimedLength != this.Header.TotalLength)
            {
                "Either malformed packet, or wrong parsing".Alert();
            }
        }

        // This gives us direct, high-speed access to the header fields
        public readonly ref IPv4Header Header => ref Unsafe.AsRef<IPv4Header>(_packetBuffer);

        /// <summary>
        /// Returns a Slice of the buffer containing only the Payload (TCP/UDP/ICMP).
        /// This automatically skips the IP Header and any IP Options.
        /// </summary>
        public Span<byte> GetPayload()
        {
            int offset = Header.HeaderLength;
            int totalLen = Header.TotalLength;

            // Safety: IHL (offset) must be at least 20 bytes (value 5).
            // Also ensure the header doesn't claim to be larger than the total packet.
            if (offset < 20 || offset > totalLen)
                return Span<byte>.Empty;

            int length = totalLen - offset;

            // The logic is now offset-safe and length-safe
            return new Span<byte>(_packetBuffer + offset, length);
        }

        /// <summary>
        /// Returns the raw TCP segment starting pointer.
        /// </summary>
        public readonly unsafe byte* GetTcpPointer(byte* basePtr)
        {
            return basePtr + Header.HeaderLength;
        }

        public string GetSource()
        {
            return this.Header.SourceIpString;
        }

        public string GetDestination()
        {
            return this.Header.DestIpString;
        }
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    public struct IPv4Header
    {
        // Byte 0: [Version (4 bits)][IHL (4 bits)]
        private readonly byte _versionAndIhl;

        // Byte 1: Differentiated Services
        public byte Tos;

        // Bytes 2-3: Total Length (Big-Endian)
        private ushort _totalLength;

        // Bytes 4-5: ID (Big-Endian)
        private readonly ushort _id;

        // Bytes 6-7: Flags (3 bits) + Frag Offset (13 bits)
        private readonly ushort _flagsAndOffset;

        // Byte 8: Time to Live
        public byte Ttl;

        // Byte 9: Protocol (TCP = 6)
        public byte Protocol;

        // Bytes 10-11: Checksum
        public ushort Checksum;

        // Bytes 12-15: Source IP (Already in Network Byte Order from wire)
        public uint SourceIp;

        // Bytes 16-19: Destination IP (Already in Network Byte Order from wire)
        public uint DestIp;

        // --- HELPER PROPERTIES ---

        /// <summary>
        /// Returns the human-readable string for the Source IP.
        /// </summary>
        public readonly string SourceIpString => new IPAddress(SourceIp).ToString();

        /// <summary>
        /// Returns the human-readable string for the Destination IP.
        /// </summary>
        public readonly string DestIpString => new IPAddress(DestIp).ToString();

        public void SetTotalLength(ushort value) => _totalLength = BinaryPrimitives.ReverseEndianness(value);

        public readonly int Version => _versionAndIhl >> 4;

        public readonly int HeaderLength => (_versionAndIhl & 0x0F) * 4;

        public readonly ushort TotalLength => BinaryPrimitives.ReverseEndianness(_totalLength);

        public readonly bool DontFragment => (BinaryPrimitives.ReverseEndianness(_flagsAndOffset) & 0x4000) != 0;
    }
}
