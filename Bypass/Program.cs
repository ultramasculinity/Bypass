using Bypass;
using Bypass.ChainOfResp;
using Bypass.ChainOfResp.TCP;

unsafe class Program
{

    static void Main(string[] args)
    {
        Console.Title = "TLS SHUFFLE v1.0";
        Console.WriteLine("--- TLS SNI SHUFFLE (v4/v6) ---");

        StartLogging();

        Thread tcpThread = new(() =>
        {
            TCPOutboundHandler<ShuffleSNI> handler = new(new ShuffleSNI(new StandardSender(default)));
            handler.Run();
        });
        tcpThread.Start();
        tcpThread.Join();
    }

    private static void StartLogging()
    {
        ThreadPool.QueueUserWorkItem(a =>
        {
            while (true)
            {
                while (Logging._logs.TryDequeue(out (ConsoleColor color, string log) item))
                {
                    Console.ForegroundColor = item.color;
                    Console.WriteLine(item.log);
                    Console.WriteLine();
                }
                Thread.Yield();
            }
        });
    }
}