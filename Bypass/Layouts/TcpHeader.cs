using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace Bypass.Layouts
{
    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    public struct TcpHeader
    {
        public ushort SourcePort;      // Big-Endian
        public ushort DestPort;        // Big-Endian
        public uint SequenceNumber;    // Big-Endian
        public uint AckNumber;         // Big-Endian

        // Byte 12: [Offset (4b)] [Reserved (3b)] [AE/NS (1b)]
        private readonly byte _offsetReservedAE;

        // Byte 13: [CWR] [ECE] [URG] [ACK] [PSH] [RST] [SYN] [FIN]
        private readonly byte _flags;

        public ushort WindowSize;      // Big-Endian
        public ushort Checksum;
        public ushort UrgentPointer;

        // --- CORE PROPERTIES ---
        public readonly ushort PortSrc => BinaryPrimitives.ReverseEndianness(SourcePort);
        public readonly ushort PortDst => BinaryPrimitives.ReverseEndianness(DestPort);
        public readonly uint Seq => BinaryPrimitives.ReverseEndianness(SequenceNumber);
        public readonly uint Ack => BinaryPrimitives.ReverseEndianness(AckNumber);
        public readonly int HeaderLength => (_offsetReservedAE >> 4) * 4;

        // --- FLAG CHECKING ---

        // Byte 12 Bits
        public readonly bool IsReservedSet => (_offsetReservedAE & 0x0E) != 0; // Check the 3 reserved bits
        public readonly bool IsAE => (_offsetReservedAE & 0x01) != 0;        // Accurate ECN / NS bit

        // Byte 13 Bits
        public readonly bool IsCwr => (_flags & 0x80) != 0;
        public readonly bool IsEce => (_flags & 0x40) != 0;
        public readonly bool IsUrg => (_flags & 0x20) != 0;
        public readonly bool IsAck => (_flags & 0x10) != 0;
        public readonly bool IsPsh => (_flags & 0x08) != 0;
        public readonly bool IsRst => (_flags & 0x04) != 0;
        public readonly bool IsSyn => (_flags & 0x02) != 0;
        public readonly bool IsFin => (_flags & 0x01) != 0;
        public unsafe void WriteSequenceNumber(Span<byte> tcpStart, uint newSeq)
        {
            // Sequence number is at offset 4 in the TCP header
            BinaryPrimitives.WriteUInt32BigEndian(tcpStart.Slice(4, 4), newSeq);
        }

        /// <summary>
        /// Returns the full 12-bit flags value as seen in Wireshark (e.g., 0xF04).
        /// </summary>
        public readonly ushort RawFlags => (ushort)(((_offsetReservedAE & 0x0F) << 8) | _flags);
    }
}