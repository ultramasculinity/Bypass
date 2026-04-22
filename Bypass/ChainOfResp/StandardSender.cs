using Bypass.Layouts.NetworkLayer;
using WinDivertWrapper;

namespace Bypass.ChainOfResp
{
    internal class StandardSender(IChainProcessor? next) : IChainProcessor
    {
        private readonly IChainProcessor? _next = next;

        public void Process<T>(ref T packet, ref WinDivertParameters _params) where T : struct, INetworkPacket
        {
            WinDivertNative.WinDivertSend(_params.Handle, _params.PacketBuffer, _params.PacketLength, out _, ref _params.Address)/*.LogSuccessivesent()*/;
            _next?.Process(ref packet, ref _params);
        }
    }
}
