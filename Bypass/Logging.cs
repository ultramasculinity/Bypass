using Bypass.Layouts;
using Bypass.Layouts.NetworkLayer;
using System.Collections.Concurrent;

namespace Bypass
{
    public static class Logging
    {
        public static ConcurrentQueue<(ConsoleColor color, string log)> _logs = new();
        public static void LogPath<T>(this T packet) where T : INetworkPacket
        {
            ConsoleColor color = typeof(T) == typeof(IPV4Packet) ? ConsoleColor.Green : ConsoleColor.Yellow;
            packet.LogPath(color);
        }

        public static void LogPathFail<T>(this T packet) where T : INetworkPacket
        {
            packet.LogPath(ConsoleColor.Red);
        }

        private static void LogPath<T>(this T packet, ConsoleColor color) where T : INetworkPacket
        {
            _logs.Enqueue((color, $"{packet.GetSource()} => {packet.GetDestination()}"));
        }

        private static void LogPath<T>(this T packet, TcpSegment segment, ConsoleColor color) where T : INetworkPacket
        {
            _logs.Enqueue((color, $"{packet.GetSource()}:{segment.Header.PortSrc} => {packet.GetDestination()}:{segment.Header.DestPort}"));
        }

        public static void LogPayload(this Span<byte> load)
        {
            Console.ForegroundColor = ConsoleColor.Yellow;

            int min = Math.Min(load.Length, 20);

            for (int i = 0; i < min; i++)
            {
                Console.Write($"{load[i]:X2} ");
            }
            Console.Write("...");
            Console.WriteLine();
            Console.ResetColor();
        }
        public static string LogPayload(this string load)
        {
            _logs.Enqueue((ConsoleColor.Yellow, load));
            return load;
        }
        public static void Alert(this string log)
        {
            _logs.Enqueue((ConsoleColor.Red, log));
        }

        public static void Info(this string log)
        {
            _logs.Enqueue((ConsoleColor.Green, log));
        }

        public static void LogSuccessivesent(this bool sent)
        {
            Console.ForegroundColor = !sent ? ConsoleColor.Red : ConsoleColor.Green;

            Console.WriteLine(sent ? "->..." : "->X");
            Console.ResetColor();
        }
    }
}
