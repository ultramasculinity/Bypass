using Bypass.Layouts.NetworkLayer;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Bypass.Layouts
{
    public ref struct TcpSegment
    {
        private const int KnownHeaderSize = 20;
        public static bool TryParse(Span<byte> ipPayload, out TcpSegment segment)
        {
            segment = default;

            if (ipPayload.Length < KnownHeaderSize)
                return false;

            segment = new TcpSegment(ipPayload);
            int headerLen = segment.Header.HeaderLength;

            if (headerLen < KnownHeaderSize || headerLen > 60 || ipPayload.Length < headerLen)
            {
                segment = default;
                return false;
            }

            return true;
        }

        internal readonly Span<byte> _segmentBuffer;

        public readonly ref TcpHeader Header => ref MemoryMarshal.AsRef<TcpHeader>(_segmentBuffer);

        private TcpSegment(Span<byte> tcpData)
        {
            _segmentBuffer = tcpData;
        }

        public readonly Span<byte> GetPayload()
        {
            int offset = Header.HeaderLength;
            if (offset < 20 || offset > _segmentBuffer.Length)
                return [];

            return _segmentBuffer.Slice(offset);
        }

        public readonly int PayloadLength => _segmentBuffer.Length - Header.HeaderLength;

        public readonly string GetConnectionId<T>(T networkPacket) where T : INetworkPacket
        {
            string from = networkPacket.GetSource();
            string to = networkPacket.GetDestination();

            return $"{from}:{this.Header.PortSrc}->{to}:{this.Header.PortDst}";
        }

        public readonly string GetReverseConnectionId<T>(T networkPacket) where T : INetworkPacket
        {
            string from = networkPacket.GetSource();
            string to = networkPacket.GetDestination();
            return $"{to}:{this.Header.PortDst}->{from}:{this.Header.PortSrc}";
        }

        public readonly unsafe byte[] CaptureHeader()
        {
            byte[] header = new byte[Header.HeaderLength];
            CaptureHeader(header);
            return header;
        }

        public readonly unsafe void CaptureHeader(Span<byte> storage)
        {
            if(storage.Length != Header.HeaderLength)
            {
                throw new InvalidOperationException("Invalid buffer size");
            }
            Buffer.MemoryCopy(Unsafe.AsPointer(ref _segmentBuffer[0]), Unsafe.AsPointer(ref storage[0]), Header.HeaderLength, Header.HeaderLength);
        }
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    public unsafe struct TcpHeader
    {
        public ushort SourcePort;
        public ushort DestPort;
        public uint SequenceNumber;
        public uint AckNumber;

        private readonly byte _offsetReservedAE;

        private readonly byte _flags;

        public ushort WindowSize;
        public ushort Checksum;
        public ushort UrgentPointer;

        public readonly ushort PortSrc => BinaryPrimitives.ReverseEndianness(SourcePort);
        public readonly ushort PortDst => BinaryPrimitives.ReverseEndianness(DestPort);
        public uint Seq
        {
            get => BinaryPrimitives.ReverseEndianness(SequenceNumber);
            set
            {
                this.SequenceNumber = BinaryPrimitives.ReverseEndianness(value);
            }
        }
        public readonly uint Ack => BinaryPrimitives.ReverseEndianness(AckNumber);
        public readonly int HeaderLength => (_offsetReservedAE >> 4) * 4;

        public readonly bool IsReservedSet => (_offsetReservedAE & 0x0E) != 0;
        public readonly bool IsAE => (_offsetReservedAE & 0x01) != 0;

        public readonly bool IsCwr => (_flags & 0x80) != 0;
        public readonly bool IsEce => (_flags & 0x40) != 0;
        public readonly bool IsUrg => (_flags & 0x20) != 0;
        public readonly bool IsAck => (_flags & 0x10) != 0;
        public readonly bool IsPsh => (_flags & 0x08) != 0;
        public readonly bool IsRst => (_flags & 0x04) != 0;
        public readonly bool IsSyn => (_flags & 0x02) != 0;
        public readonly bool IsFin => (_flags & 0x01) != 0;

        public readonly unsafe void WriteSequenceNumber(Span<byte> tcpStart, uint newSeq)
        {
            BinaryPrimitives.WriteUInt32BigEndian(tcpStart.Slice(4, 4), newSeq);
        }

        public readonly ushort RawFlags => (ushort)(((_offsetReservedAE & 0x0F) << 8) | _flags);
    }
}