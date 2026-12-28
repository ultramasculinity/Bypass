using Bypass.Layouts;
using Bypass.Layouts.NetworkLayer;
using Bypass.PacketAnalisys;
using System.Runtime.CompilerServices;
using WinDivertWrapper;
using static Bypass.Layouts.TlsFrameHelper;

namespace Bypass.ChainOfResp.TCP
{
    internal unsafe class ShuffleSNI<T> : IChainProcessor where T : IChainProcessor
    {
        internal struct TcpSequense
        {
            public readonly uint ExpectedSeq => Seq + Length;
            public uint Seq { get; set; }
            public uint Length { get; set; }
        }

        private readonly Random _random = new();

        private readonly Dictionary<string, (TcpSequense seq, byte[] data)> waitingForHandshake = [];


        private readonly T _next;

        public ShuffleSNI(T next)
        {
            _next = next;
        }

        public void Process<T>(ref T packet, ref WinDivertParameters _params) where T : struct, INetworkPacket
        {
            Span<byte> ipPayload = packet.GetPayload();
            if (!TcpSegment.TryParse(ipPayload, out TcpSegment segment))
            {
                throw new InvalidOperationException("Only TCP packets expected");
            }

            string connectionId = segment.GetConnectionId(packet);
            GetSegmentPayload(connectionId, ref segment, out Span<byte> tlsPaylaod, out TcpSequense seq);

            TlsFrameHeader header = default;

            if (!_params.Address.Outbound)
            {
                $"{connectionId} packet claimed to be not outbound!".Alert();
            }

            if (tlsPaylaod.Length >= 9
                && (TlsHandshakeType)tlsPaylaod[5] == TlsHandshakeType.ClientHello
                && TryGetFrameHeader(tlsPaylaod, ref header)
                && header.Type == TlsContentType.Handshake)
            {
                if (tlsPaylaod.Length < header.Length)
                {
                    CaptureFirstPartOfHandshake(ref header, ref segment, tlsPaylaod, connectionId);
                    $"Got first chunk for {connectionId} Client Hello. Waiting for second.".Info();
                    return;
                }
                else if (TrySendTwoHandshakes(ref segment, ref packet, seq.Seq, tlsPaylaod, _params))
                {
                    return;
                }
                else
                {
                    "Failed to parce TLC Client Hello".Alert();
                }
            }

            _next?.Process(ref packet, ref _params);
            return;
        }

        public bool TrySendTwoHandshakes<T>(ref TcpSegment lastTcpSegment,
                                            ref T lastPacket,
                                            uint seq,
                                            Span<byte> tlsPaylaod,
                                            WinDivertParameters _params) where T : struct, INetworkPacket
        {
            TlsFrameInfo info = default;
            if (!TryGetFrameInfo(tlsPaylaod, ref info, ProcessingOptions.All, default))
            {
                "Failed to parse TLS payload".Alert();
                return false;
            }

            info.TargetName.LogPayload();
            string fakeSni = GetValidSNI(info.TargetName);
            byte[] fakepayload = new byte[tlsPaylaod.Length];
            tlsPaylaod.CopyTo(fakepayload);
            for (int i = 0, j = (int)(info.TargetNamePointer - (byte*)Unsafe.AsPointer(ref tlsPaylaod[0])); i < fakeSni.Length; i++, j++)
            {
                fakepayload[j] = (byte)fakeSni[i];
            }

            info = default;
            if (!TryGetFrameInfo(fakepayload, ref info, ProcessingOptions.All, default))
            {
                "Failed to parse TLS payload".Alert();
                return false;
            }
            else
            {
                info.TargetName.LogPayload();
            }
            byte shortPath = GetDPIpathLenght();
            byte hops = lastPacket.HopLimits;
            lastPacket.HopLimits = shortPath;
            lastTcpSegment.SplitRecursive(fakepayload, seq, ref lastPacket, true).SendPackets(_params);
            lastPacket.HopLimits = hops;
            lastTcpSegment.SplitRecursive(tlsPaylaod, seq, ref lastPacket, true).SendPackets(_params);

            return true;
        }

        private byte GetDPIpathLenght()
        {
            return 8;// hardcode for now.
        }

        private string GetValidSNI(string realDomain)
        {
            return WhileListProvider.GetLegalDomain(realDomain);
        }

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
            else
            {
                sequence = new TcpSequense
                {
                    Seq = segment.Header.Seq,
                    Length = (uint)tlsPaylaod.Length
                };
            }
            return affected;
        }
    }
}
