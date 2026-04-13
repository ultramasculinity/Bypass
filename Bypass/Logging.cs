using Bypass.Layouts.NetworkLayer;

namespace Bypass
{
    public static class Logging
    {
        public static void LogPath<T>(this T packet) where T : INetworkPacket
        {
            ConsoleColor color = typeof(T) == typeof(IPV4Packet) ? ConsoleColor.Green : ConsoleColor.Yellow;
            Console.ForegroundColor = color;
            Console.WriteLine($"{packet.GetSource()} => {packet.GetDestination()}");
            Console.ResetColor();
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
        public static void LogPayload(this string load)
        {
            Console.ForegroundColor = ConsoleColor.Yellow;

            int min = Math.Min(load?.Length ?? 0, 20);

            for (int i = 0; i < min; i++)
            {
                Console.Write($"{load[i]:X2} ");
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

        public static void LogSuccessivesent(this bool sent)
        {
            Console.ForegroundColor = !sent ? ConsoleColor.Red : ConsoleColor.Green;

            Console.WriteLine(sent ? "->..." : "->X");
            Console.ResetColor();
        }
    }
}
