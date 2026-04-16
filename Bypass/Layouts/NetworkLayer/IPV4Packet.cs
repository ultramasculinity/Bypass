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
            //if(claimedLength != this.Header.TotalLength)
            //{
            //    "Either malformed packet, or wrong parsing".Alert();
            //}
        }
        public readonly ref IPv4Header Header => ref Unsafe.AsRef<IPv4Header>(_packetBuffer);

        public Span<byte> GetPayload()
        {
            int offset = Header.HeaderLength;
            int totalLen = Header.TotalLength;
            
            if (offset < 20 || offset > totalLen)
                return Span<byte>.Empty;

            int length = totalLen - offset;

            return new Span<byte>(_packetBuffer + offset, length);
        }

        public readonly unsafe byte* GetTcpPointer(byte* basePtr) => basePtr + Header.HeaderLength;

        public string GetSource() => this.Header.SourceIpString;

        public string GetDestination() => this.Header.DestIpString;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    public struct IPv4Header
    {
        private readonly byte _versionAndIhl;

        public byte Tos;

        private ushort _totalLength;

        private readonly ushort _id;

        private readonly ushort _flagsAndOffset;

        public byte Ttl;

        public byte Protocol;

        public ushort Checksum;

        public uint SourceIp;

        public uint DestIp;

        public readonly string SourceIpString => new IPAddress(SourceIp).ToString();

        public readonly string DestIpString => new IPAddress(DestIp).ToString();

        public void SetTotalLength(ushort value) => _totalLength = BinaryPrimitives.ReverseEndianness(value);

        public readonly int Version => _versionAndIhl >> 4;

        public readonly int HeaderLength => (_versionAndIhl & 0x0F) * 4;

        public readonly ushort TotalLength => BinaryPrimitives.ReverseEndianness(_totalLength);

        public readonly bool DontFragment => (BinaryPrimitives.ReverseEndianness(_flagsAndOffset) & 0x4000) != 0;
    }
}
