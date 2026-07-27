using Bypass.Layouts;
using Bypass.Layouts.NetworkLayer;
using System.Runtime.CompilerServices;
using System.Text;
using WinDivertWrapper;
using static Bypass.Layouts.TlsFrameHelper;

namespace Bypass.ChainOfResp.TCP
{
    internal unsafe class TcpResetResistance(IChainProcessor? next) : IChainProcessor
    {
        private const string Not = " not";
        
        private readonly IChainProcessor? _next = next;
                
        private readonly Dictionary<string, (TcpSequense seq, byte[] data)> waitingForHandshake = [];
        internal struct TcpSequense
        {
            public readonly uint ExpectedSeq => Seq + Length;
            public uint Seq;
            public uint Length;
        }

        public void Process<T>(ref T packet, ref WinDivertParameters _params) where T : struct, INetworkPacket
        {
            Span<byte> payload = packet.GetPayload();
            if (!TcpSegment.TryParse(payload, out TcpSegment segment))
            {
                throw new InvalidOperationException("Only TCP packets expected");
            }

            string connectionId = segment.GetConnectionId(packet);
            GetSegmentPayload(connectionId, ref segment, out Span<byte> tlsPaylaod, out TcpSequense seq);

            TlsFrameHeader header = new();

            if (tlsPaylaod.Length >= 9
                && (TlsHandshakeType)tlsPaylaod[5] == TlsHandshakeType.ClientHello
                && TryGetFrameHeader(tlsPaylaod, ref header)
                && header.Type == TlsContentType.Handshake)
            {
                if (tlsPaylaod.Length < header.Length)
                {
                    CaptureFirstPartOfHandshake(ref header, ref segment, tlsPaylaod, connectionId);
                    return;
                }
                else if (SplitAndSend(tlsPaylaod, seq.Length == default ? segment.Header.Seq : seq.Seq, ref segment, ref packet, _params))
                {
                    $"All good for.............{connectionId}".Info();
                    return;
                }
                $"Something went wrong for {connectionId}".Alert();
            }

            _next?.Process(ref packet, ref _params);
            return;
        }

        public bool SplitAndSend<T>(
            Span<byte> fullTlsData,
            uint seq,
            ref TcpSegment lastTcpSegment,
            ref T lastPacket,
            WinDivertParameters _params) where T : struct, INetworkPacket
        {
            TlsFrameInfo info = default;
            #region SplitPreparation
            if (!TryGetFrameInfo(fullTlsData, ref info, ProcessingOptions.All, default))
            {
                "Failed to parse tlc client hello".Alert();

                return false;
            }

            byte* start = (byte*)Unsafe.AsPointer(ref fullTlsData[0]);
            byte* sni = info.TargetNamePointer;
            byte* sniMiddle = sni + info.TargetName.Length / 2;
            info.TargetName.LogPayload();

            int split = (int)sniMiddle - (int)start;
            #endregion

            Span<byte> firstHalfHandhake = fullTlsData[..split];
            Span<byte> secondHalfHandhake = fullTlsData[split..];

            List<byte[]> packets = [..lastTcpSegment.SplitRecursive(firstHalfHandhake, seq, ref lastPacket),
                                    ..lastTcpSegment.SplitRecursive(secondHalfHandhake, seq+(uint)firstHalfHandhake.Length, ref lastPacket, true)];

            WinDivertAddress cp = _params.Address;
            cp.Impostor = true;
            cp.IPChecksum = false;
            WinDivertParameters alter = new()
            {
                Handle = _params.Handle,
                Address = ref cp,
            };
            StringBuilder sb = new("Packets are sent.........");
            for (int i = 0; i < packets.Count; i++)
            {
                byte[] packetBuffer = packets[i];
                fixed(byte* ptr = packetBuffer)
                {
                    nint bufferPointer = (nint)ptr;
                    WinDivertNative.WinDivertHelperCalcChecksums(bufferPointer, (uint)packetBuffer.Length, ref alter.Address, (ulong)(WinDivertChecksumFlags.NoIP | WinDivertChecksumFlags.NoICMP | WinDivertChecksumFlags.NoICMPv6 | WinDivertChecksumFlags.NoUDP));
                    bool isSent = WinDivertNative.WinDivertSend(alter.Handle, bufferPointer, (uint)packetBuffer.Length, out _, ref alter.Address);
                    sb.Append($"{packetBuffer.Length} bytes are{(isSent ? string.Empty : Not)} sent| ");
                }                
            }
            sb.ToString().Info();

            return true;
        }

        //private static byte[] EnsureSeqNums<T>(List<byte[]> packets, long expectedSeq) where T : struct, INetworkPacket
        //{
        //    List<byte> result = [];
        //    StringBuilder sb = new();
        //    for (int i = 0; i < packets.Count; i++)
        //    {
        //        byte[] packetBuffer = packets[i];
        //        T packet = new();
        //        packet.Initialize((byte*)Unsafe.AsPointer(ref packetBuffer[0]), (uint)packetBuffer.Length, true);
        //        Span<byte> payload = packet.GetPayload();
        //        if (!TcpSegment.TryParse(payload, out TcpSegment segment))
        //        {
        //            "Failed To parse TcpSegment".Alert();
        //        }
        //        long real = segment.Header.Seq;
        //        if (real != expectedSeq)
        //        {
        //            sb.AppendLine($"for {i + 1} segment seq mismatch is {real - expectedSeq} bytes.");
        //        }
        //        Span<byte> chunk = segment.GetPayload();

        //        expectedSeq += (uint)chunk.Length;
        //        result.AddRange(chunk);
        //    }
        //    if (sb.Length > 0)
        //    {
        //        sb.ToString().Alert();
        //    }

        //    return result.ToArray();
        //}

        private void CaptureFirstPartOfHandshake(
            ref TlsFrameHeader header,
            ref TcpSegment segment,
            Span<byte> tlsPaylaod,
            string connectionId)
        {
            byte[] storage = new byte[header.Length];
            tlsPaylaod.CopyTo(storage);
            TcpSequense seq = new()
            {
                Seq = segment.Header.Seq,
                Length = (uint)tlsPaylaod.Length
            };
            waitingForHandshake[connectionId] = (seq, storage);
        }

        private bool GetSegmentPayload(string connectionId, ref TcpSegment segment, out Span<byte> tlsPaylaod, out TcpSequense sequence)
        {
            sequence = default;
            tlsPaylaod = segment.GetPayload();
            bool affected;
            if (affected = waitingForHandshake.TryGetValue(connectionId, out (TcpSequense seq, byte[] data) val) && val.seq.ExpectedSeq == segment.Header.Seq)
            {
                tlsPaylaod.CopyTo(val.data.AsSpan(val.data.Length - tlsPaylaod.Length));
                tlsPaylaod = val.data;
                waitingForHandshake.Remove(connectionId);
                sequence = val.seq;
                $"Packet was reassembled...{connectionId}".Info();
            }
            return affected;
        }
    }
}