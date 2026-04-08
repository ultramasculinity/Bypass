using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;

namespace Bypass.Layouts
{
    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    public struct IPv4Header
    {
        // Byte 0: [Version (4 bits)][IHL (4 bits)]
        private byte _versionAndIhl;

        // Byte 1: Differentiated Services
        public byte Tos;

        // Bytes 2-3: Total Length (Big-Endian)
        private ushort _totalLength;

        // Bytes 4-5: ID (Big-Endian)
        private ushort _id;

        // Bytes 6-7: Flags (3 bits) + Frag Offset (13 bits)
        private ushort _flagsAndOffset;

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