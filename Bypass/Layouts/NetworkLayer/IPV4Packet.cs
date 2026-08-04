using System.Buffers.Binary;
using System.Net;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Bypass.Layouts.NetworkLayer
{
    public unsafe  struct IPV4Packet : INetworkPacket
    {
        internal static Dictionary<uint, string> _ipV4Cache = [];

        public IPV4Packet(byte* buffer, uint claimedLength)
        {
            Initialize(buffer, claimedLength, true);
        }

        public unsafe void Initialize(byte* buffer, uint claimedLength, bool lengthChek = false)
        {
            this._packetBuffer = buffer;

            if (lengthChek &&  claimedLength != Header.TotalLength)
            {
                "IP packet size, differs from claimed by WinDivert".Alert();
            }
        }

        internal byte* _packetBuffer;

        public readonly ref IPv4Header Header => ref Unsafe.AsRef<IPv4Header>(_packetBuffer);

        public byte HopLimits
        {
            get
            {
                return this.Header.Ttl;
            }
            set
            {
                this.Header.Ttl = value;
            }
        }

        public readonly Span<byte> GetPayload()
        {
            int offset = Header.HeaderLength;
            int totalLen = Header.TotalLength;

            if (offset < 20 || offset > totalLen)
                return Span<byte>.Empty;

            int length = totalLen - offset;

            return new Span<byte>(_packetBuffer + offset, length);
        }

        public readonly string GetSource() => this.Header.SourceIpString;

        public readonly string GetDestination() => this.Header.DestIpString;

        public readonly byte[] Capture()
        {
            byte[] data = new byte[Header.HeaderLength];
            Buffer.MemoryCopy(this._packetBuffer, Unsafe.AsPointer(ref data[0]), Header.HeaderLength, Header.HeaderLength);
            return data;
        }

        public readonly int GetHeaderLength() => Header.HeaderLength;

        public readonly unsafe byte* GetAddress() => this._packetBuffer;

        public readonly void SetPayloadLength(ushort length)
        {
            int dick = this.Header.HeaderLength + length;
            this.Header.TotalLength = (ushort)dick;
        }
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    public struct IPv4Header
    {
        private readonly byte _versionAndIhl;

        public byte Tos;

        private ushort _totalLength;

        private ushort _id;

        private readonly ushort _flagsAndOffset;

        public byte Ttl;

        public byte Protocol;

        public ushort Checksum;

        public uint SourceIp;

        public uint DestIp;

        public readonly string SourceIpString => IPV4Packet._ipV4Cache.TryGetValue(SourceIp, out var result) ? result : IPV4Packet._ipV4Cache[SourceIp] = new IPAddress(SourceIp).ToString();

        public readonly string DestIpString => IPV4Packet._ipV4Cache.TryGetValue(DestIp, out var result) ? result : IPV4Packet._ipV4Cache[DestIp] = new IPAddress(DestIp).ToString();

        public void SetTotalLength(ushort value) => _totalLength = BinaryPrimitives.ReverseEndianness(value);

        public readonly int Version => _versionAndIhl >> 4;

        public readonly int HeaderLength => (_versionAndIhl & 0x0F) * 4;

        public ushort TotalLength
        {
            readonly get => BinaryPrimitives.ReverseEndianness(_totalLength);
            set
            {
                this._totalLength = BinaryPrimitives.ReverseEndianness(value);
            }
        }
        public ushort Id
        {
            readonly get => BinaryPrimitives.ReverseEndianness(this._id);
            set
            {
                this._id = BinaryPrimitives.ReverseEndianness(value);
            }
        }

        public readonly bool DontFragment => (BinaryPrimitives.ReverseEndianness(_flagsAndOffset) & 0x4000) != 0;
    }
}
