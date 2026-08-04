using System.Buffers.Binary;
using System.Net;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Bypass.Layouts.NetworkLayer
{
    public unsafe struct IPV6Packet : INetworkPacket
    {
        internal static Dictionary<Int128, string> _ipV6Cache = [];
        private byte* _packetBuffer;
        private const int FixedHeaderSize = 40;

        public readonly ref IPv6Header Header => ref Unsafe.AsRef<IPv6Header>(_packetBuffer);

        public byte HopLimits
        {
            get => this.Header.HopLimit;
            set => this.Header.HopLimit = value;
        }

        public IPV6Packet(byte* buffer, uint claimedLength)
        {
            Initialize(buffer, claimedLength, true);
        }

        public unsafe void Initialize(byte* buffer, uint claimedLength, bool lengthChek = false)
        {
            _packetBuffer = buffer;

            if (lengthChek && claimedLength != (uint)(Header.PayloadLength + GetTcpOffset()))
            {
                "IP packet size, differs from claimed".Alert();
            }
        }

        public Span<byte> GetPayload()
        {
            int offset = GetTcpOffset();
            // The payload length must be adjusted if extension headers were skipped
            int actualPayloadLength = Header.PayloadLength - (offset - FixedHeaderSize);
            return new Span<byte>(_packetBuffer + offset, Math.Max(0, actualPayloadLength));
        }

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

        public readonly string GetSource() => this.Header.SourceAddress();

        public readonly string GetDestination() => this.Header.DestinationAddress();

        public byte[] Capture()
        {
            byte[] data = new byte[this.GetTcpOffset()];// ensure. next header logic to be checked.
            Buffer.MemoryCopy(this._packetBuffer, Unsafe.AsPointer(ref data[0]), data.Length, data.Length);
            return data;
        }

        public int GetHeaderLength()
        {
            return this.GetTcpOffset();
        }

        public readonly unsafe byte* GetAddress() => this._packetBuffer;

        public readonly void SetPayloadLength(ushort length)
        {
            this.Header.PayloadLength = length;
        }
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    public unsafe struct IPv6Header
    {
        private readonly uint _versionClassFlow;
        public ushort _payloadLength;

        public byte NextHeader;
        public byte HopLimit;

        public Int128 _sourceAddress;
        public Int128 _destinationAddress;

        public readonly string SourceAddress()
        {
            if (!IPV6Packet._ipV6Cache.TryGetValue(this._sourceAddress, out string result))
            {
                Int128 inverted = _sourceAddress;
                result = IPV6Packet._ipV6Cache[this._sourceAddress] = new IPAddress(new Span<byte>(&inverted, 16)).ToString();
            }
            return result;
        }

        public readonly string DestinationAddress()
        {
            if (!IPV6Packet._ipV6Cache.TryGetValue(this._destinationAddress, out string result))
            {
                Int128 inverted = _destinationAddress;
                result = IPV6Packet._ipV6Cache[this._destinationAddress] = new IPAddress(new Span<byte>(&inverted, 16)).ToString();
            }
            return result;
        }

        public ushort PayloadLength
        {
            readonly get => BinaryPrimitives.ReverseEndianness(_payloadLength);
            set
            {
                _payloadLength = BinaryPrimitives.ReverseEndianness(value);
            }
        }
        public readonly int Version => (int)((BinaryPrimitives.ReverseEndianness(_versionClassFlow) >> 28) & 0x0F);
    }
}