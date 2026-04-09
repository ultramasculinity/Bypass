using Bypass.Layouts.NetworkLayer;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Bypass
{
    public static class Logging
    {
        public static void LogPath<T>(this T packet) where T : INetworkPacket
        {
            ConsoleColor color = (typeof(T) == typeof(IPV4Packet) ? ConsoleColor.Green : ConsoleColor.Cyan);
            Console.ForegroundColor = color;
            Console.WriteLine($"{packet.GetSource()} => {packet.GetDestination()}");
            Console.ResetColor();
        }

        public static void LogPayload(Span<byte> load)
        {
            Console.ForegroundColor = ConsoleColor.Magenta;
            int min = Math.Min(load.Length, 20);
            for (int i = 0; i < min; i++)
            {
                Console.Write(Convert.ToString(load[i]));
            }
            Console.Write("...");
            Console.WriteLine();
            Console.ResetColor();
        }

        public static void Alert(this string log)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine(log);
            Console.ResetColor();
        }
    }
}
