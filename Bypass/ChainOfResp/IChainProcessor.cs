using Bypass.Layouts.NetworkLayer;
using WinDivertWrapper;

namespace Bypass.ChainOfResp
{
    public interface IChainProcessor
    {
        public void Process<T>(T packet, ref WinDivertParameters _params) where T : INetworkPacket
        {

        }
    }
}
